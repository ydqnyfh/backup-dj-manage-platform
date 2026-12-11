import json
import os
import subprocess
import sys
from datetime import timedelta

from django.conf import settings
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.http import JsonResponse
from django.shortcuts import render
from django.utils import timezone
from django.views.decorators.http import require_http_methods

SYNC_SCRIPT = os.path.join(str(settings.BASE_DIR), "sync_policies.py")
SYNC_LOG = os.path.join(str(settings.BASE_DIR), "sync.log")

# 首页总览统计所用时区（北京时间），用于界定「当天」
DASHBOARD_TZ = timezone.get_fixed_timezone(8 * 60)
DASHBOARD_CACHE_KEY = "tybf:dashboard:live"
DASHBOARD_CACHE_TTL = 60  # 秒，避免每次打开首页都登录平台


@login_required
def home(request):
    """首页：向 Vue 前端传递当前用户数据。"""
    user_data = {
        "username": request.user.username,
        "is_superuser": request.user.is_superuser,
    }
    return render(request, "home.html", {"user_json": user_data})


@login_required
def api_policies(request):
    """备份策略清单 API。"""
    from backup.models import BackupPolicy

    data = list(
        BackupPolicy.objects.values(
            "id", "name", "backup_type", "source", "backup_dir", "target",
            "schedule", "retention", "status", "last_run",
            "platform_id", "platform__name",
        )
    )
    for row in data:
        row["platform_name"] = row.pop("platform__name") or "-"
    return JsonResponse({"code": 0, "data": data})


@login_required
def api_policy_detail(request, pk):
    """单个备份策略详情：策略信息 + 近期执行记录 + 全部备份集。"""
    from backup.models import BackupPolicy

    policy = BackupPolicy.objects.filter(pk=pk).first()
    if policy is None:
        return JsonResponse({"code": 1, "msg": "策略不存在"}, status=404)

    info = {
        "id": policy.id,
        "name": policy.name,
        "backup_type": policy.backup_type,
        "source": policy.source,
        "backup_dir": policy.backup_dir,
        "target": policy.target,
        "schedule": policy.schedule,
        "retention": policy.retention,
        "status": policy.status,
        "last_run": policy.last_run,
        "platform_id": policy.platform_id,
        "platform_name": policy.platform.name if policy.platform_id else "-",
    }
    runs = list(
        policy.runs.values(
            "id", "run_id", "state", "subtype", "start_time", "end_time",
            "duration", "source_size", "backup_set_size", "storage_size",
            "file_count", "pool_name",
        )[:30]
    )
    sets = list(
        policy.sets.values(
            "id", "set_uuid", "name", "backup_type", "start_time", "end_time",
            "source_size", "size", "storage_size", "pool_name",
        )
    )
    return JsonResponse({"code": 0, "data": {"policy": info, "runs": runs, "sets": sets}})


@login_required
def api_pools(request):
    """存储资源池清单 API：实时从鼎甲平台获取（支持多平台聚合）。"""
    from backup.platform import collect_storage_pools, summarize_storage

    platform_id = request.GET.get("platform")
    pools, errors = collect_storage_pools(platform_id or None)
    return JsonResponse({"code": 0, "data": pools,
                         "summary": summarize_storage(pools), "errors": errors})


# ---------------------------------------------------------------------------
# 首页总览统计
# ---------------------------------------------------------------------------
def _today_range():
    """返回北京时间的当天起止（UTC aware），供当天任务统计使用。"""
    now_cn = timezone.localtime(timezone.now(), DASHBOARD_TZ)
    day_start_cn = now_cn.replace(hour=0, minute=0, second=0, microsecond=0)
    day_end_cn = day_start_cn + timedelta(days=1)
    return (day_start_cn.astimezone(timezone.utc),
            day_end_cn.astimezone(timezone.utc),
            day_start_cn.strftime("%Y-%m-%d"))


def _today_run_stats(platform_id=None):
    """当天执行任务总量与成功率（数据来自库内执行记录，cron 每 10 分钟刷新）。"""
    from backup.models import BackupJobRun
    from backup.platform import RUN_FAILED_STATES, RUN_SUCCESS_STATES

    start_utc, end_utc, day_text = _today_range()
    qs = BackupJobRun.objects.filter(start_time__gte=start_utc, start_time__lt=end_utc)
    if platform_id:
        qs = qs.filter(policy__platform_id=platform_id)
    total = qs.count()
    success = qs.filter(state__in=sorted(RUN_SUCCESS_STATES)).count()
    failed = qs.filter(state__in=sorted(RUN_FAILED_STATES)).count()
    running = total - success - failed
    rate = round(success * 100.0 / total, 1) if total else 0.0
    return {
        "date": day_text,
        "total": total,
        "success": success,
        "failed": failed,
        "running": running,
        "rate": rate,
    }


def _db_policy_stats(platform_id=None):
    """平台不可用时，用库内策略数据兜底统计在线/离线/未正常调度数量。"""
    from backup.models import BackupPolicy

    qs = BackupPolicy.objects.all()
    if platform_id:
        qs = qs.filter(platform_id=platform_id)
    total = qs.count()
    # 在线 = 正常调度状态（空闲 / 运行中 / 已完成），历史值 ok 兼容计入
    online = qs.filter(status__in=("idle", "running", "completed", "ok")).count()
    offline = total - online
    # 库内兜底时无调度状态细节，未正常调度 ≈ 离线（错误/异常状态本就计入离线）
    return {"job_total": total, "job_online": online,
            "job_offline": offline, "job_abnormal": offline}


def _recent_daily_stats(platform_id=None, days=30):
    """近 N 天每天备份数据量（按备份开始时间、北京时间分天，源数据量汇总）。

    一次查询取回区间内的执行记录后在内存分天，避免按天循环查库。
    """
    from backup.models import BackupJobRun

    now_cn = timezone.localtime(timezone.now(), DASHBOARD_TZ)
    today_cn = now_cn.replace(hour=0, minute=0, second=0, microsecond=0)
    first_cn = today_cn - timedelta(days=days - 1)
    end_utc = (today_cn + timedelta(days=1)).astimezone(timezone.utc)

    qs = BackupJobRun.objects.filter(
        start_time__gte=first_cn.astimezone(timezone.utc),
        start_time__lt=end_utc)
    if platform_id:
        qs = qs.filter(policy__platform_id=platform_id)

    buckets = {}
    for start_time, src, bset, stor in qs.values_list(
            "start_time", "source_size", "backup_set_size", "storage_size"):
        if start_time is None:
            continue
        if timezone.is_naive(start_time):
            start_time = timezone.make_aware(start_time, timezone.utc)
        key = timezone.localtime(start_time, DASHBOARD_TZ).strftime("%Y-%m-%d")
        row = buckets.setdefault(
            key, {"size": 0, "set_size": 0, "stor_size": 0, "runs": 0})
        row["size"] += int(src or 0)
        row["set_size"] += int(bset or 0)
        row["stor_size"] += int(stor or 0)
        row["runs"] += 1

    out = []
    for i in range(days - 1, -1, -1):
        d0 = today_cn - timedelta(days=i)
        key = d0.strftime("%Y-%m-%d")
        row = buckets.get(key) or {"size": 0, "set_size": 0,
                                   "stor_size": 0, "runs": 0}
        out.append({
            "date": d0.strftime("%m-%d"),
            "full_date": key,
            "size": row["size"],
            "set_size": row["set_size"],
            "stor_size": row["stor_size"],
            "runs": row["runs"],
        })
    return out


@login_required
def api_dashboard(request):
    """首页总览：存储容量、策略在线/离线、当天任务量与成功率。

    ?platform=<id>  查看指定平台；缺省 / all 为多套平台合并数据。
    """
    from backup.platform import collect_platform_stats

    force = request.GET.get("refresh") in ("1", "true")
    sel = (request.GET.get("platform") or "all").strip()
    cached = None if force else cache.get(DASHBOARD_CACHE_KEY)
    if cached:
        stats, errors = cached
    else:
        stats, errors = collect_platform_stats()
        cache.set(DASHBOARD_CACHE_KEY, (stats, errors), DASHBOARD_CACHE_TTL)

    platforms = stats.get("platforms") or []
    entry = None
    if sel not in ("", "all"):
        entry = next(
            (e for e in platforms if str(e.get("platform_id")) == sel), None)
        if entry is None:  # 未知平台 id，回退为合并视图
            sel = "all"

    if entry is not None:
        # 单平台视图：直接取该平台的小计
        policy = {
            "total": entry.get("job_total", 0),
            "online": entry.get("job_online", 0),
            "offline": entry.get("job_offline", 0),
            "abnormal": entry.get("job_abnormal", 0),
        }
        source = "platform"
        if not entry["ok"] or not policy["total"]:
            fallback = _db_policy_stats(entry.get("platform_id"))
            if fallback["job_total"] > policy["total"] or not entry["ok"]:
                policy, source = fallback, "database"
        platform_id = entry.get("platform_id")
        errors = [] if entry["ok"] else [{
            "platform_id": entry.get("platform_id"),
            "platform_name": entry.get("platform_name"),
            "msg": entry.get("error") or "平台不可用",
        }]
    else:
        policy = {
            "total": stats.get("job_total", 0),
            "online": stats.get("job_online", 0),
            "offline": stats.get("job_offline", 0),
            "abnormal": stats.get("job_abnormal", 0),
        }
        source = "platform"
        if not policy["total"] and errors:
            policy = _db_policy_stats()
            source = "database"
        platform_id = None

    storage = {
        "total_size": entry.get("total_size", 0) if entry else stats.get("total_size", 0),
        "used_size": entry.get("used_size", 0) if entry else stats.get("used_size", 0),
        "free_size": entry.get("free_size", 0) if entry else stats.get("free_size", 0),
        "used_percent": entry.get("used_percent", 0.0) if entry else stats.get("used_percent", 0.0),
        "pool_count": entry.get("pool_count", 0) if entry else stats.get("pool_count", 0),
        "node_count": entry.get("node_count", 0) if entry else stats.get("node_count", 0),
        "platform_count": 1 if entry else stats.get("platform_count", 0),
        "platform_ok": (1 if entry["ok"] else 0) if entry else stats.get("platform_ok", 0),
        "available": bool(entry.get("pool_count")) if entry else bool(stats.get("pool_count")),
    }

    # 平台切换下拉框选项（含未启用的，便于前端展示完整清单）
    options = [{"id": e.get("platform_id"), "name": e.get("platform_name"),
                "ok": e.get("ok", False)} for e in platforms]

    return JsonResponse({
        "code": 0,
        "data": {
            "scope": "all" if entry is None else str(entry.get("platform_id")),
            "scope_name": "全部平台（合并）" if entry is None else entry.get("platform_name"),
            "platform_options": options,
            "storage": storage,
            "policy": policy,
            "policy_source": source,
            "today": _today_run_stats(platform_id),
            "daily": _recent_daily_stats(platform_id),
            "errors": errors,
            "updated_at": timezone.localtime(timezone.now(), DASHBOARD_TZ)
                                    .strftime("%Y-%m-%d %H:%M:%S"),
        },
    })


# ---------------------------------------------------------------------------
# 鼎甲平台对接配置
# ---------------------------------------------------------------------------
def _platform_dict(p, with_count=True):
    """序列化平台配置（不返回明文密码）。"""
    item = {
        "id": p.id,
        "name": p.name,
        "base_url": p.base_url,
        "username": p.username,
        "verify_ssl": p.verify_ssl,
        "enabled": p.enabled,
        "is_default": p.is_default,
        "remark": p.remark,
        "status": p.status,
        "status_text": p.get_status_display(),
        "status_msg": p.status_msg,
        "last_check": p.last_check,
        "last_sync": p.last_sync,
        "created_at": p.created_at,
        "has_password": bool(p.password_enc),
    }
    if with_count:
        item["policy_count"] = p.policies.count()
    return item


@login_required
def api_platforms(request):
    """平台配置列表 / 新增。"""
    from backup.models import DbackupPlatform

    if request.method == "GET":
        data = [_platform_dict(p) for p in DbackupPlatform.objects.all()]
        return JsonResponse({"code": 0, "data": data})

    # POST 新增
    try:
        payload = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"code": 1, "msg": "请求参数格式错误"})

    name = (payload.get("name") or "").strip()
    base_url = (payload.get("base_url") or "").strip()
    username = (payload.get("username") or "").strip()
    if not (name and base_url and username):
        return JsonResponse({"code": 1, "msg": "平台名称、接口地址、登录账号均不能为空"})

    p = DbackupPlatform(
        name=name,
        base_url=base_url,
        username=username,
        verify_ssl=bool(payload.get("verify_ssl")),
        enabled=payload.get("enabled", True) is not False,
        is_default=bool(payload.get("is_default")),
        remark=(payload.get("remark") or "").strip(),
    )
    p.set_password(payload.get("password") or "")
    if not DbackupPlatform.objects.exists():
        p.is_default = True
    p.save()
    return JsonResponse({"code": 0, "data": _platform_dict(p), "msg": "平台已新增"})


@login_required
@require_http_methods(["POST", "DELETE"])
def api_platform_detail(request, pk):
    """平台配置修改 / 删除。"""
    from backup.models import DbackupPlatform

    p = DbackupPlatform.objects.filter(pk=pk).first()
    if p is None:
        return JsonResponse({"code": 1, "msg": "平台配置不存在"}, status=404)

    if request.method == "DELETE":
        if DbackupPlatform.objects.count() <= 1:
            return JsonResponse({"code": 1, "msg": "至少保留一套平台配置"})
        name = p.name
        p.delete()
        return JsonResponse({"code": 0, "msg": "平台「%s」已删除" % name})

    try:
        payload = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"code": 1, "msg": "请求参数格式错误"})

    if payload.get("name") is not None:
        p.name = (payload.get("name") or "").strip() or p.name
    if payload.get("base_url") is not None:
        p.base_url = (payload.get("base_url") or "").strip() or p.base_url
    if payload.get("username") is not None:
        p.username = (payload.get("username") or "").strip() or p.username
    if payload.get("remark") is not None:
        p.remark = (payload.get("remark") or "").strip()
    if payload.get("verify_ssl") is not None:
        p.verify_ssl = bool(payload.get("verify_ssl"))
    if payload.get("enabled") is not None:
        p.enabled = bool(payload.get("enabled"))
    if payload.get("is_default") is not None:
        p.is_default = bool(payload.get("is_default"))
    # 密码留空表示不修改
    if payload.get("password"):
        p.set_password(payload["password"])
    p.save()
    return JsonResponse({"code": 0, "data": _platform_dict(p), "msg": "平台配置已保存"})


@login_required
@require_http_methods(["POST"])
def api_platform_test(request, pk):
    """测试平台连通性（同时更新状态）。"""
    from backup.models import DbackupPlatform
    from backup.platform import make_conn, test_connection

    p = DbackupPlatform.objects.filter(pk=pk).first()
    if p is None:
        return JsonResponse({"code": 1, "msg": "平台配置不存在"}, status=404)
    try:
        payload = json.loads(request.body or b"{}")
    except ValueError:
        payload = {}

    # 表单里刚改过但未保存的地址/账号/密码也能直接测
    conn = make_conn(
        payload.get("base_url") or p.base_url,
        payload.get("username") or p.username,
        payload.get("password") or p.get_password(),
        payload.get("verify_ssl") if payload.get("verify_ssl") is not None else p.verify_ssl,
        p.pk, p.name,
    )
    ok, msg, jobs = test_connection(conn)
    if payload.get("base_url") is None:  # 未传新参数时才落库状态
        p.mark_check(ok, msg)
    return JsonResponse({"code": 0 if ok else 1, "msg": msg, "data": {"ok": ok, "job_count": jobs}})


@login_required
@require_http_methods(["POST"])
def api_platform_sync(request, pk):
    """触发平台数据同步（后台执行 sync_policies.py）。"""
    from backup.models import DbackupPlatform

    if int(pk) == 0:  # 0 = 全部启用平台
        target = "all"
        label = "全部启用平台"
    else:
        p = DbackupPlatform.objects.filter(pk=pk).first()
        if p is None:
            return JsonResponse({"code": 1, "msg": "平台配置不存在"}, status=404)
        target = str(p.pk)
        label = p.name

    cmd = [sys.executable, SYNC_SCRIPT, "--platform", target]
    try:
        with open(SYNC_LOG, "ab") as fh:
            fh.write(("\n===== 手动触发同步（%s） =====\n" % label)
                     .encode("utf-8"))
            fh.flush()
            subprocess.Popen(cmd, cwd=str(settings.BASE_DIR),
                             stdout=fh, stderr=subprocess.STDOUT,
                             start_new_session=True)
    except Exception as exc:  # noqa: BLE001
        return JsonResponse({"code": 1, "msg": "启动同步失败：%s" % exc})

    return JsonResponse({"code": 0, "msg": "已启动「%s」的数据同步，稍后刷新查看结果" % label})


@login_required
def api_sync_log(request):
    """查看同步日志尾部（便于界面提示同步结果）。"""
    lines = int(request.GET.get("lines") or 40)
    lines = max(1, min(lines, 500))
    if not os.path.isfile(SYNC_LOG):
        return JsonResponse({"code": 0, "data": {"lines": [], "msg": "暂无同步日志"}})
    try:
        with open(SYNC_LOG, "r", errors="ignore") as fh:
            content = fh.readlines()
    except OSError as exc:
        return JsonResponse({"code": 1, "msg": "读取日志失败：%s" % exc})

    tail = [ln.rstrip("\n") for ln in content[-lines:]]
    running = False
    try:
        out = subprocess.check_output(["pgrep", "-fa", "sync_policies.py"],
                                      stderr=subprocess.DEVNULL)
        running = bool(out.strip())
    except Exception:  # noqa: BLE001 - pgrep 不可用则视为未知
        running = False
    return JsonResponse({"code": 0, "data": {"lines": tail, "running": running}})


@login_required
def api_set_files(request, pk):
    """某个备份集内的文件清单。

    优先走平台文件浏览接口，不可用时回退解析备份集目录索引。
    """
    from backup.models import BackupPolicy, BackupSet
    from backup.platform import get_set_files

    policy = BackupPolicy.objects.filter(pk=pk).first()
    if policy is None:
        return JsonResponse({"code": 1, "msg": "策略不存在"}, status=404)

    set_uuid = (request.GET.get("set_uuid") or "").strip()
    if not set_uuid:
        return JsonResponse({"code": 1, "msg": "缺少备份集参数"}, status=400)

    bset = BackupSet.objects.filter(policy_id=policy.id, set_uuid=set_uuid).first()
    if bset is None:
        return JsonResponse({"code": 1, "msg": "备份集不存在"}, status=404)

    try:
        result = get_set_files(policy.resource_uuid, set_uuid,
                               platform_id=policy.platform_id)
    except Exception as exc:  # noqa: BLE001 - 对外统一错误结构
        return JsonResponse({"code": 1, "msg": "获取文件清单失败：%s" % exc})

    return JsonResponse({
        "code": 0,
        "data": {
            "set": {
                "set_uuid": set_uuid,
                "name": bset.name,
                "backup_type": bset.backup_type,
                "start_time": bset.start_time,
                "end_time": bset.end_time,
                "source_size": bset.source_size,
                "size": bset.size,
                "storage_size": bset.storage_size,
                "pool_name": bset.pool_name,
            },
            "source": result.get("source"),
            "note": result.get("note") or "",
            "volume": result.get("volume") or "",
            "files": result.get("files") or [],
        },
    })


# ---------------------------------------------------------------------------
# 邮件服务器（SMTP）对接配置
# ---------------------------------------------------------------------------
from backup.mailer import SECURITY_LABEL  # noqa: E402 - 与本节代码就近放置


def _mail_dict(cfg, obj=None):
    """序列化邮件配置（不返回明文密码）。"""
    sec = (cfg.get("security") or "none").lower()
    return {
        "enabled": bool(cfg.get("enabled")),
        "host": cfg.get("host") or "",
        "port": int(cfg.get("port") or 25),
        "security": sec,
        "security_text": SECURITY_LABEL.get(sec, "不加密"),
        "username": cfg.get("username") or "",
        "from_email": cfg.get("from_email") or "",
        "from_name": cfg.get("from_name") or "",
        "recipients": cfg.get("recipients") or "",
        "timeout": int(cfg.get("timeout") or 10),
        "has_password": bool(cfg.get("password")),
        "status": obj.status if obj else "unknown",
        "status_text": obj.get_status_display() if obj else "未检测",
        "status_msg": obj.status_msg if obj else "",
        "last_test": obj.last_test if obj else None,
        "updated_at": obj.updated_at if obj else None,
    }


def _mail_merge(cfg, payload):
    """用请求参数覆盖已保存配置，得到「待测试 / 待保存」的有效配置。"""
    merged = dict(cfg)
    if payload.get("host") is not None:
        merged["host"] = (payload.get("host") or "").strip()
    if payload.get("port") is not None:
        try:
            merged["port"] = int(payload.get("port") or 0) or 25
        except (TypeError, ValueError):
            merged["port"] = 25
    if payload.get("security") is not None:
        merged["security"] = (payload.get("security") or "none").lower()
    if payload.get("username") is not None:
        merged["username"] = (payload.get("username") or "").strip()
    if payload.get("password"):
        merged["password"] = payload.get("password")
    if payload.get("from_email") is not None:
        merged["from_email"] = (payload.get("from_email") or "").strip()
    if payload.get("from_name") is not None:
        merged["from_name"] = (payload.get("from_name") or "").strip()
    if payload.get("recipients") is not None:
        merged["recipients"] = (payload.get("recipients") or "").strip()
    if payload.get("timeout") is not None:
        try:
            merged["timeout"] = max(1, min(int(payload.get("timeout") or 10), 120))
        except (TypeError, ValueError):
            merged["timeout"] = 10
    if payload.get("enabled") is not None:
        merged["enabled"] = bool(payload.get("enabled"))
    return merged


@login_required
def api_mail_config(request):
    """邮件服务器配置读取 / 保存（全局单条）。"""
    from backup.models import MailServer
    from backup.mailer import apply_to_settings, get_config

    if request.method == "GET":
        cfg = get_config()
        return JsonResponse({"code": 0, "data": _mail_dict(cfg, cfg.get("obj"))})

    try:
        payload = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"code": 1, "msg": "请求参数格式错误"})

    cfg = get_config()
    merged = _mail_merge(cfg, payload)
    host = merged.get("host") or ""
    if host and not (merged.get("from_email") or merged.get("username")):
        return JsonResponse({"code": 1, "msg": "请填写发件人邮箱（或认证账号）"})

    obj = cfg.get("obj") or MailServer()
    old_host = (obj.host or "") if obj.pk else ""
    obj.enabled = bool(merged.get("enabled"))
    obj.host = host
    obj.port = int(merged.get("port") or 25)
    obj.security = merged.get("security") or "none"
    obj.username = merged.get("username") or ""
    obj.from_email = merged.get("from_email") or ""
    obj.from_name = merged.get("from_name") or ""
    obj.recipients = merged.get("recipients") or ""
    obj.timeout = int(merged.get("timeout") or 10)
    if payload.get("password"):  # 密码留空表示不修改
        obj.set_password(payload["password"])
    if not host or host != old_host:
        # 服务器地址变了（或清空）后旧的测试结论不再可信
        obj.status = "unknown"
        obj.status_msg = ""
    obj.save()

    cfg = get_config()
    apply_to_settings(cfg)
    return JsonResponse({
        "code": 0,
        "data": _mail_dict(cfg, cfg.get("obj")),
        "msg": "邮件服务器配置已保存",
    })


@login_required
@require_http_methods(["POST"])
def api_mail_test(request):
    """用当前配置（可带未保存的表单参数）发送一封测试邮件。"""
    from backup.mailer import get_config, test_send

    try:
        payload = json.loads(request.body or b"{}")
    except ValueError:
        payload = {}

    cfg = get_config()
    merged = _mail_merge(cfg, payload)
    to = (payload.get("to") or "").strip() or merged.get("recipients")
    ok, msg = test_send(merged, to)

    # 仅在用已保存配置测试时回写状态，避免表单草稿把正式配置标记成失败
    obj = cfg.get("obj")
    if obj is not None and payload.get("host") is None:
        obj.mark_test(ok, msg)
    return JsonResponse({"code": 0 if ok else 1, "msg": msg,
                         "data": {"ok": ok, "to": to or ""}})


@login_required
def api_db_config(request):
    """外部数据库实例配置读取 / 保存（全局单条）。"""
    from backup.extdb import get_config
    from backup.models import ExternalDatabase

    if request.method == "GET":
        cfg = get_config()
        return JsonResponse({"code": 0, "data": _db_dict(cfg, cfg.get("obj"))})

    try:
        payload = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"code": 1, "msg": "请求参数格式错误"})

    from backup.extdb import merge
    cfg = get_config()
    merged = merge(cfg, payload)
    if not merged.get("host"):
        return JsonResponse({"code": 1, "msg": "请填写主机地址"})

    obj = cfg.get("obj") or ExternalDatabase()
    old_host = (obj.host or "") if obj.pk else ""
    old_type = obj.db_type if obj.pk else ""
    obj.db_type = merged.get("db_type") or "mysql"
    obj.host = merged.get("host") or ""
    obj.port = int(merged.get("port") or 3306)
    obj.database = merged.get("database") or ""
    obj.username = merged.get("username") or ""
    obj.timeout = int(merged.get("timeout") or 10)
    obj.enabled = bool(merged.get("enabled"))
    obj.remark = merged.get("remark") or ""
    if payload.get("password"):  # 密码留空表示不修改
        obj.set_password(payload["password"])
    if obj.host != old_host or obj.db_type != old_type:
        # 地址或类型变了后旧的测试结论不再可信
        obj.status = "unknown"
        obj.status_msg = ""
    obj.save()

    cfg = get_config()
    return JsonResponse({
        "code": 0,
        "data": _db_dict(cfg, cfg.get("obj")),
        "msg": "数据库对接配置已保存",
    })


@login_required
@require_http_methods(["POST"])
def api_db_test(request):
    """用当前配置（可带未保存的表单参数）测试外部数据库连通性。"""
    from backup.extdb import get_config, merge, test_connection

    try:
        payload = json.loads(request.body or b"{}")
    except ValueError:
        payload = {}

    cfg = get_config()
    merged = merge(cfg, payload)
    ok, msg = test_connection(merged)

    # 仅在用已保存配置测试时回写状态，避免表单草稿把正式配置标记成失败
    obj = cfg.get("obj")
    if obj is not None and payload.get("host") is None:
        obj.mark_test(ok, msg)
    return JsonResponse({"code": 0 if ok else 1, "msg": msg,
                         "data": {"ok": ok}})


def _db_dict(cfg, obj=None):
    """序列化外部数据库配置（不返回明文密码）。"""
    from backup.extdb import DB_TYPE_LABEL, DB_TYPE_DRIVER, _driver_available

    dt = (cfg.get("db_type") or "mysql").lower()
    return {
        "db_type": dt,
        "db_type_text": DB_TYPE_LABEL.get(dt, dt),
        "driver_ok": _driver_available(DB_TYPE_DRIVER.get(dt, "")),
        "host": cfg.get("host") or "",
        "port": int(cfg.get("port") or 3306),
        "database": cfg.get("database") or "",
        "username": cfg.get("username") or "",
        "timeout": int(cfg.get("timeout") or 10),
        "enabled": bool(cfg.get("enabled")),
        "remark": cfg.get("remark") or "",
        "has_password": bool(cfg.get("password")),
        "status": obj.status if obj else "unknown",
        "status_text": obj.get_status_display() if obj else "未检测",
        "status_msg": obj.status_msg if obj else "",
        "last_test": obj.last_test if obj else None,
        "updated_at": obj.updated_at if obj else None,
    }


@login_required
def api_platform_hosts(request, platform_id):
    """获取指定鼎甲平台的在线客户端列表（供工单备份配置选择主机）。"""
    from backup.platform import fetch_platform_hosts

    cache_key = "tybf:hosts:%s" % platform_id
    cached = cache.get(cache_key)
    if cached is not None:
        return JsonResponse({"code": 0, "data": cached, "cached": True})

    try:
        hosts = fetch_platform_hosts(platform_id, only_online=True)
    except Exception as exc:
        return JsonResponse({"code": 1, "msg": "获取客户端失败：%s" % exc})

    cache.set(cache_key, hosts, 60)
    return JsonResponse({"code": 0, "data": hosts})


@login_required
def api_platform_fs(request, platform_id):
    """浏览指定鼎甲平台客户端主机的文件目录（工单备份内容勾选）。

    GET 参数：host_uuid=主机UUID 或 host_ip=客户端IP；path=目录路径（缺省为根）。
    """
    from backup.platform import browse_host_fs

    host_uuid = (request.GET.get("host_uuid") or "").strip()
    host_ip = (request.GET.get("host_ip") or "").strip()
    path = request.GET.get("path") or ""
    if not host_uuid and not host_ip:
        return JsonResponse({"code": 1, "msg": "缺少主机参数"})

    try:
        data = browse_host_fs(platform_id, host_uuid=host_uuid,
                              host_ip=host_ip, path=path)
    except Exception as exc:
        return JsonResponse({"code": 1, "msg": str(exc)})

    return JsonResponse({"code": 0, "data": data})


@login_required
@require_http_methods(["POST"])
def api_ticket_execute(request):
    """执行备份工单：按工单备份配置在鼎甲平台上创建文件备份策略。

    POST JSON：backup_site_id / host(名(IP)标签) / backup_type / content[] /
    storage_pool / content_source / plan_type / start_time / week_day[] /
    policy_name（缺省时后端按规则生成）。
    成功返回 {"code":0, "data":{job_uuid, name}}；失败 {"code":1, "msg":...}。
    """
    from backup.platform import create_file_backup_job

    try:
        f = json.loads(request.body or "{}")
    except Exception:
        return JsonResponse({"code": 1, "msg": "请求参数格式错误"})

    site_id = f.get("backup_site_id") or ""
    host = f.get("host") or ""
    content = f.get("content") or []
    pool = f.get("storage_pool") or ""
    if not site_id:
        return JsonResponse({"code": 1, "msg": "缺少备份站点参数"})
    if not host:
        return JsonResponse({"code": 1, "msg": "缺少主机参数"})
    if not content:
        return JsonResponse({"code": 1, "msg": "备份内容为空"})
    if not pool:
        return JsonResponse({"code": 1, "msg": "缺少存储池参数"})

    name = (f.get("policy_name") or "").strip()
    week_day = f.get("week_day") or []
    if isinstance(week_day, str):
        week_day = [week_day]
    try:
        result = create_file_backup_job(
            platform_id=site_id,
            name=name or "TYBF-工单-%s" % timezone.now().strftime("%Y%m%d%H%M%S"),
            host_label=host,
            content=[str(c) for c in content],
            pool_name=pool,
            backup_type=f.get("backup_type") or "全量备份",
            plan_type=f.get("plan_type") or "每周",
            start_time=f.get("start_time") or "02:00",
            week_days=week_day,
        )
    except Exception as exc:
        return JsonResponse({"code": 1, "msg": str(exc)})

    # 平台派发失败时如实报错，工单留在「待审批」以便修复后重试
    if result.get("state") == "error":
        return JsonResponse({"code": 1, "msg": "备份策略已创建但平台派发失败：%s"
                             % (result.get("state_message") or "未知原因")})

    return JsonResponse({"code": 0, "data": result,
                         "msg": "备份策略已创建：%s" % result.get("name")})
