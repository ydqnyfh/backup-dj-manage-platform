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
ITSM_SYNC_SCRIPT = os.path.join(str(settings.BASE_DIR), "sync_itsm.py")
SYNC_LOG = os.path.join(str(settings.BASE_DIR), "sync.log")

# 首页总览统计所用时区（北京时间），用于界定「当天」
DASHBOARD_TZ = timezone.get_fixed_timezone(8 * 60)
DASHBOARD_CACHE_KEY = "tybf:dashboard:live"
DASHBOARD_CACHE_TTL = 60  # 秒，避免每次打开首页都登录平台


@login_required
def home(request):
    """首页：向 Vue 前端传递当前用户数据。"""
    from .permissions import is_readonly

    user_data = {
        "username": request.user.username,
        "is_superuser": request.user.is_superuser,
        "readonly": is_readonly(request.user),
    }
    return render(request, "home.html", {"user_json": user_data})


@login_required
def api_policies(request):
    """备份策略清单 API。"""
    import re
    from collections import defaultdict

    from backup.models import BackupPolicy, ItsmBackupRecord

    def norm_strategy(name):
        # 匹配口径：按 下划线/横线 切词后去掉 full/diff 词元，再小写拼回
        toks = [t for t in re.split(r"[_\-]+", name or "") if t and t.lower() not in ("full", "diff")]
        return "_".join(toks).lower()

    # ITSM「统一备份策略」-> 应用系统 映射（一条 ITSM 记录可能登记多个策略名）
    app_map = defaultdict(set)
    for rec in ItsmBackupRecord.objects.exclude(strategyname="").exclude(application=""):
        for part in re.split(r"[,;，；|\s]+", rec.strategyname):
            key = norm_strategy(part)
            if key:
                app_map[key].add(rec.application)

    data = list(
        BackupPolicy.objects.values(
            "id", "name", "app_system", "backup_type", "source", "backup_dir", "target",
            "schedule", "retention", "status", "last_run", "creation_time",
            "platform_id", "platform__name",
        )
    )
    for row in data:
        row["platform_name"] = row.pop("platform__name") or "-"
        # 本系统登记的应用系统优先；未登记时按策略名（去掉 full/diff）匹配 ITSM 应用系统
        if not row.get("app_system"):
            apps = app_map.get(norm_strategy(row["name"]))
            row["itsm_app"] = "、".join(sorted(apps)) if apps else ""
        else:
            row["itsm_app"] = ""
    return JsonResponse({"code": 0, "data": data})


def _xlsx_bytes(sheet_name, headers, rows):
    """零依赖生成 .xlsx（纯 zipfile + OOXML，全部用 inlineStr 单元格）。

    rows 为与 headers 等长的二维列表，元素为 str；以 "=" 开头的值加前缀防公式注入。
    """
    import io
    from zipfile import ZIP_DEFLATED, ZipFile

    from xml.sax.saxutils import escape

    def cell(ref, val):
        val = "" if val is None else str(val)
        if val.startswith("="):
            val = "'" + val          # 防公式注入
        return ('<c r="%s" t="inlineStr" s="1"><is><t xml:space="preserve">%s</t></is></c>'
                % (ref, escape(val)))

    def col_letter(n):                # 1 -> A
        s = ""
        while n:
            n, r = divmod(n - 1, 26)
            s = chr(65 + r) + s
        return s

    parts = []
    for ri, row in enumerate(rows, 1):
        cells = "".join(cell("%s%d" % (col_letter(ci), ri), v)
                        for ci, v in enumerate(row, 1))
        parts.append('<row r="%d">%s</row>' % (ri, cells))

    widths = "".join('<col min="%d" max="%d" width="22" customWidth="1"/>'
                     % (i, i) for i in range(1, len(headers) + 1))
    last = col_letter(len(headers))
    sheet = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        "<cols>%s</cols>"
        '<sheetData>%s</sheetData>'
        '<autoFilter ref="A1:%s%d"/>'
        "</worksheet>" % (widths, "".join(parts), last, len(rows))
    )
    wb = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"'
        ' xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        "<sheets><sheet name=\"%s\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>"
        % escape(sheet_name)
    )
    ct = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        "</Relationships>"
    )
    wbrels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    buf = io.BytesIO()
    with ZipFile(buf, "w", ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", ct)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("xl/workbook.xml", wb)
        zf.writestr("xl/_rels/workbook.xml.rels", wbrels)
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
    return buf.getvalue()


@login_required
def api_policies_export(request):
    """备份策略清单导出 Excel：列与页面一致（另附最近执行列）。"""
    import re
    from collections import defaultdict
    from datetime import datetime

    from django.http import HttpResponse
    from urllib.parse import quote

    from backup.models import BackupPolicy, ItsmBackupRecord

    def norm_strategy(name):
        toks = [t for t in re.split(r"[_\-]+", name or "") if t and t.lower() not in ("full", "diff")]
        return "_".join(toks).lower()

    app_map = defaultdict(set)
    for rec in ItsmBackupRecord.objects.exclude(strategyname="").exclude(application=""):
        for part in re.split(r"[,;，；|\s]+", rec.strategyname):
            key = norm_strategy(part)
            if key:
                app_map[key].add(rec.application)

    TYPE = {"full": "完全备份", "incr": "增量备份", "incremental": "增量备份", "diff": "差异备份"}
    STATUS = {"running": "运行中", "completed": "已完成", "canceled": "已取消",
              "paused": "已暂停", "idle": "空闲", "disabled": "已禁用",
              "error": "错误", "not_scheduled": "未正常调度",
              "ok": "正常", "failed": "异常"}

    headers = ["策略名称", "应用系统", "所属平台", "类型", "主机", "备份目录",
               "备份目标", "保留期限", "状态", "最近执行", "创建时间"]
    rows = [headers]
    qs = (BackupPolicy.objects
          .values("name", "app_system", "backup_type", "source", "backup_dir", "target",
                  "retention", "status", "last_run", "creation_time", "platform__name")
          .order_by("id"))
    for r in qs:
        last_run = r.get("last_run")
        created = r.get("creation_time")
        app_system = r.get("app_system") or ""
        if not app_system:
            apps = app_map.get(norm_strategy(r.get("name") or ""))
            app_system = "、".join(sorted(apps)) if apps else ""
        rows.append([
            r.get("name") or "",
            app_system,
            r.get("platform__name") or "-",
            TYPE.get(r.get("backup_type"), r.get("backup_type") or ""),
            r.get("source") or "",
            r.get("backup_dir") or "",
            r.get("target") or "",
            r.get("retention") or "",
            STATUS.get(r.get("status"), r.get("status") or ""),
            last_run.strftime("%Y-%m-%d %H:%M:%S") if last_run else "",
            created.strftime("%Y-%m-%d %H:%M:%S") if created else "",
        ])

    data = _xlsx_bytes("备份策略", headers, rows)
    today = datetime.now().strftime("%Y%m%d")
    fname = "备份策略清单_%s.xlsx" % today
    resp = HttpResponse(data,
                        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    resp["Content-Disposition"] = (
        "attachment; filename=policies_%s.xlsx; filename*=UTF-8''%s"
        % (today, quote(fname)))
    return resp


@login_required
def api_policy_detail(request, pk):
    """单个备份策略详情：策略信息 + 近期执行记录 + 全部备份集。"""
    from backup.models import BackupPolicy

    policy = BackupPolicy.objects.filter(pk=pk).first()
    if policy is None:
        return JsonResponse({"code": 1, "msg": "策略不存在"}, status=404)

    # 未登记应用系统时，按策略名（去掉 full/diff）匹配 ITSM 应用系统
    itsm_app = ""
    if not policy.app_system:
        import re as _re
        from collections import defaultdict

        from backup.models import ItsmBackupRecord

        def _norm(name):
            toks = [t for t in _re.split(r"[_\-]+", name or "") if t and t.lower() not in ("full", "diff")]
            return "_".join(toks).lower()

        app_map = defaultdict(set)
        for rec in ItsmBackupRecord.objects.exclude(strategyname="").exclude(application=""):
            for part in _re.split(r"[,;，；|\s]+", rec.strategyname):
                key = _norm(part)
                if key:
                    app_map[key].add(rec.application)
        apps = app_map.get(_norm(policy.name))
        itsm_app = "、".join(sorted(apps)) if apps else ""

    info = {
        "id": policy.id,
        "name": policy.name,
        "app_system": policy.app_system,
        "itsm_app": itsm_app,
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
    copies, copies_error = _fetch_policy_copies(policy)
    return JsonResponse({"code": 0, "data": {
        "policy": info, "runs": runs, "sets": sets,
        "copies": copies, "copies_error": copies_error,
    }})


def _fetch_policy_copies(policy):
    """查询该备份策略的「池复制作业」执行情况（按作业名匹配，实时查鼎甲平台，缓存 60 秒）。

    数据源 /d2/r/v2/replicate/jobs（与控制台「池复制作业」页同源）：
    作业名（name）或子流量（minor_resource_name）等于策略名即视为该策略的复制记录。
    展示字段与控制台一致：作业/类型/源存储池/目的存储池/目的备份服务器/主机/
    子流量/备份时间/数据量/状态/创建时间/耗时（耗时 = finish-start，与控制台口径一致）。
    返回 (copies, error)；copies 按备份时间倒序，最多 20 条。
    """
    from backup.platform import load_conns, login

    if not policy.platform_id:
        return [], ""
    cache_key = "tybf:copies:%s" % policy.id
    cached = cache.get(cache_key)
    if cached is not None:
        return cached.get("copies", []), cached.get("error", "")

    copies, error = [], ""
    try:
        from datetime import datetime as _dt

        conns = load_conns(platform_id=policy.platform_id)
        if not conns:
            raise RuntimeError("平台连接配置不可用")
        conn = conns[0]
        s, H = login(conn)
        base = conn["base_url"]

        # 1) 按作业名取池复制作业（name 支持服务端过滤；分页拉全）
        matched, offset = [], 0
        while True:
            rj = s.get(base + "/d2/r/v2/replicate/jobs",
                       params={"scope": "all", "name": policy.name,
                               "limit": 100, "offset": offset},
                       headers=H, timeout=60).json()
            page = rj.get("rows", []) if isinstance(rj, dict) else (rj or [])
            matched.extend(page)
            if len(page) < 100 or offset >= 3000:
                break
            offset += 100
        # 服务端过滤不完全可靠，再做一次本地精确过滤（作业名/子流量任一命中）
        matched = [x for x in matched
                   if x.get("name") == policy.name
                   or x.get("minor_resource_name") == policy.name]

        rows = []
        if matched:
            # 2) 名称映射：源/目的存储池、主机（IP）、目的备份服务器
            def _paged(endpoint, limit=500):
                out, off = [], 0
                while True:
                    j = s.get(base + endpoint,
                              params={"scope": "all", "limit": limit, "offset": off},
                              headers=H, timeout=60).json()
                    rs = j.get("rows", []) if isinstance(j, dict) else (j or [])
                    out.extend(rs)
                    if len(rs) < limit or off >= 20000:
                        break
                    off += limit
                return out

            pool_map = {p.get("uuid"): p.get("name")
                        for p in _paged("/d2/r/v2/storage/pools") if p.get("uuid")}
            host_map = {}
            for hh in _paged("/d2/r/v2/hosts"):
                if hh.get("uuid"):
                    host_map[hh["uuid"]] = hh.get("address") or hh.get("nodename") or ""
            server_map = {}
            try:
                peers = s.get(base + "/d2/r/v2/peer/servers",
                              params={"scope": "all"}, headers=H, timeout=30).json()
                if isinstance(peers, dict):
                    peers = peers.get("rows", peers.get("data", [])) or []
                for pv in peers:
                    if isinstance(pv, dict) and pv.get("uuid"):
                        server_map[pv["uuid"]] = pv.get("alias") or pv.get("name") or ""
            except Exception:  # noqa: BLE001 - 目的备份服务器名拿不到时显示 -
                pass

            # 3) 组装行（字段与控制台列一致）
            TAKE_OK = {"completed", "failed", "stopped", "suspended"}

            def _take_time(x):
                # 与控制台口径一致：完成/失败/停止/挂起且起止齐全时 = finish - start
                st, ft = x.get("start_time"), x.get("finish_time")
                if x.get("state") not in TAKE_OK or not st or not ft:
                    return None
                try:
                    d = _dt.strptime(ft, "%Y-%m-%d %H:%M:%S") \
                        - _dt.strptime(st, "%Y-%m-%d %H:%M:%S")
                    return max(0, int(d.total_seconds()))
                except Exception:  # noqa: BLE001
                    return None

            for x in matched:
                src, tgt = x.get("source_pool_uuid"), x.get("target_pool_uuid")
                rows.append({
                    "run_id": x.get("id") or 0,
                    "job_name": x.get("name") or "-",
                    "type": x.get("type") or "replicate",
                    "source_pool": pool_map.get(src) or src or "-",
                    "target_pool": pool_map.get(tgt) or tgt or "-",
                    "target_server": server_map.get(x.get("target_server_uuid")) or "-",
                    "host": host_map.get(x.get("host_uuid")) or "-",
                    "minor_resource_name": x.get("minor_resource_name") or "-",
                    "backup_start_time": x.get("backup_start_time") or "-",
                    "backup_set_size": int(x.get("backup_set_size") or 0),
                    "state": (x.get("state") or "").lower(),
                    "create_time": x.get("create_time") or "-",
                    "duration": _take_time(x),
                })
        rows.sort(key=lambda r: r["create_time"], reverse=True)
        copies = rows[:20]
    except Exception as exc:  # noqa: BLE001 - 平台不可达时降级为空列表
        error = str(exc)[:200]

    cache.set(cache_key, {"copies": copies, "error": error}, 60)
    return copies, error


@login_required
@require_http_methods(["POST"])
def api_policy_app_system(request, pk):
    """维护备份策略的「应用系统」（鼎甲作业无此字段，由本系统登记）。

    POST JSON：{"app_system": "..."}；只读账号由中间件统一拦截。
    """
    from backup.models import BackupPolicy

    policy = BackupPolicy.objects.filter(pk=pk).first()
    if policy is None:
        return JsonResponse({"code": 1, "msg": "策略不存在"})
    try:
        f = json.loads(request.body or "{}")
    except Exception:
        return JsonResponse({"code": 1, "msg": "请求参数格式错误"})

    value = (f.get("app_system") or "").strip()
    if len(value) > 100:
        return JsonResponse({"code": 1, "msg": "应用系统名称不超过 100 字符"})
    policy.app_system = value
    policy.save(update_fields=["app_system"])
    return JsonResponse({"code": 0, "data": {"id": policy.id, "app_system": policy.app_system},
                         "msg": "应用系统已更新" if value else "已清空应用系统"})


@login_required
def api_pools(request):
    """存储资源池清单 API：实时从鼎甲平台获取（支持多平台聚合）。"""
    from backup.platform import collect_storage_pools, summarize_storage

    platform_id = request.GET.get("platform")
    pools, errors = collect_storage_pools(platform_id or None)
    return JsonResponse({"code": 0, "data": pools,
                         "summary": summarize_storage(pools), "errors": errors})


@login_required
def api_storage_servers(request):
    """存储服务器清单 API：实时从鼎甲平台获取（对应控制台 存储→存储服务器）。

    ?platform=<id> 过滤单套平台。
    """
    from backup.platform import collect_storage_servers

    platform_id = request.GET.get("platform")
    servers, errors = collect_storage_servers(platform_id or None)
    resp = {"code": 0, "data": servers}
    if errors:
        resp["errors"] = errors
    return JsonResponse(resp)


@login_required
def api_tape_resources(request):
    """磁带资源 API：磁带库 + 介质（磁带）清单，实时取自鼎甲 tapemgr 接口。

    ?platform=<id> 过滤单套平台。
    返回 data=介质清单、libraries=磁带库清单、summary=汇总。
    """
    from backup.platform import collect_tape_resources, summarize_tape

    platform_id = request.GET.get("platform")
    libraries, medias, errors = collect_tape_resources(platform_id or None)
    resp = {
        "code": 0,
        "data": medias,
        "libraries": libraries,
        "summary": summarize_tape(medias, libraries),
    }
    if errors:
        resp["errors"] = errors
    return JsonResponse(resp)


# ---------------------------------------------------------------------------
# 平台告警（数据由 sync_policies.py 从鼎甲平台 /d2/r/v2/alerts 同步）
# ---------------------------------------------------------------------------
# 需重点关注的级别（>= WARNING），与控制台未读告警徽标口径一致
ALERT_ABNORMAL_LEVELS = ("WARNING", "ERROR", "CRITICAL", "EMERGENCY")
ALERT_API_LIMIT = 2000


@login_required
def api_alerts(request):
    """平台告警清单：?platform=<id|all> 过滤，返回列表 + 级别统计 + 平台下拉。"""
    from django.db.models import Count, Max

    from backup.models import DbackupAlert, DbackupPlatform
    from backup.platform import (ALERT_FACILITY_LABEL, ALERT_LEVEL_LABEL,
                                 ALERT_LEVEL_ORDER)

    qs = DbackupAlert.objects.all()
    platform_id = (request.GET.get("platform") or "").strip()
    if platform_id and platform_id != "all":
        qs = qs.filter(platform_id=platform_id)

    total = qs.count()
    by_level = {row["level"]: row["n"]
                for row in qs.values("level").annotate(n=Count("id"))}
    abnormal = sum(n for lv, n in by_level.items() if lv in ALERT_ABNORMAL_LEVELS)
    agg = qs.aggregate(last_time=Max("created_on"), last_sync=Max("synced_at"))

    rows = list(qs.values(
        "id", "alert_uuid", "created_on", "level", "facility", "module",
        "message_type", "error_code", "message", "source", "host_name",
        "job_uuid", "job_name", "platform_id", "platform__name",
    )[:ALERT_API_LIMIT])
    for r in rows:
        r["platform_name"] = r.pop("platform__name") or "-"
        r["level_text"] = ALERT_LEVEL_LABEL.get(r["level"], r["level"])
        r["facility_text"] = ALERT_FACILITY_LABEL.get(r["facility"], r["facility"] or "-")

    return JsonResponse({
        "code": 0,
        "data": rows,
        "total": total,
        "truncated": total > len(rows),
        "stats": {
            "total": total,
            "abnormal": abnormal,
            "by_level": by_level,
            "level_order": ALERT_LEVEL_ORDER,
            "level_labels": ALERT_LEVEL_LABEL,
            "last_time": agg.get("last_time"),
            "last_sync": agg.get("last_sync"),
        },
        # 下拉以库中配置的平台为准，便于区分「该平台无告警」与「未对接平台」
        "platforms": list(DbackupPlatform.objects.order_by("id").values("id", "name", "enabled")),
    })


@login_required
@require_http_methods(["POST"])
def api_alert_sync(request):
    """触发一次同步（后台执行 sync_policies.py，同时刷新策略与告警）。"""
    cmd = [sys.executable, SYNC_SCRIPT, "--platform", "all"]
    try:
        with open(SYNC_LOG, "ab") as fh:
            fh.write(("\n===== 手动触发告警同步（全部启用平台） =====\n").encode("utf-8"))
            fh.flush()
            subprocess.Popen(cmd, cwd=str(settings.BASE_DIR),
                             stdout=fh, stderr=subprocess.STDOUT,
                             start_new_session=True)
    except Exception as exc:  # noqa: BLE001
        return JsonResponse({"code": 1, "msg": "启动同步失败：%s" % exc})
    return JsonResponse({"code": 0, "msg": "已启动告警同步，稍后刷新查看结果"})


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
def api_platform_console_login(request, pk):
    """免登录跳转鼎甲控制台。

    用平台配置的账号在后端登录鼎甲，把返回的 dbackup3.session 以
    Set-Cookie 写回浏览器（借助鼎甲 nginx 的 /tybf 同源反代，Cookie 属于
    与 /d2/backupd 相同的 origin，因此浏览器会带上它直通控制台）。
    同时把 X-CSRF-Token 一并回传，前端存起来供控制台复用。
    """
    from backup.models import DbackupPlatform
    from backup.platform import make_conn, login

    p = DbackupPlatform.objects.filter(pk=pk).first()
    if p is None:
        return JsonResponse({"code": 1, "msg": "平台配置不存在"}, status=404)
    try:
        payload = json.loads(request.body or b"{}")
    except ValueError:
        payload = {}

    conn = make_conn(
        p.base_url, p.username, p.get_password(), p.verify_ssl, p.pk, p.name,
    )
    try:
        sess, extra = login(conn, timeout=15)
    except Exception as exc:  # noqa: BLE001
        return JsonResponse({"code": 1, "msg": "鼎甲登录失败：%s" % exc}, status=200)

    # login() 返回的是 requests.Session，真正的会话值在其 Cookie 里
    token = ""
    try:
        for ck in sess.cookies:
            if ck.name == "dbackup3.session":
                token = ck.value
                break
        if not token:
            token = sess.cookies.get("dbackup3.session", "")
    except Exception:  # noqa: BLE001
        token = ""
    if not token:
        return JsonResponse({"code": 1, "msg": "鼎甲登录失败：未获取到会话"}, status=200)

    # 控制台入口：先落登录页再由 SPA 自行跳转，避免未登录时 403
    base = (p.base_url or "").rstrip("/")
    console_url = payload.get("console_url") or (base + "/d2/backupd/#/")

    resp = JsonResponse({
        "code": 0,
        "msg": "ok",
        "data": {
            "console_url": console_url,
            "csrf_token": (extra or {}).get("X-CSRF-Token", ""),
        },
    })
    # 同源下发，浏览器才会接受并带到 /d2 请求上
    resp.set_cookie(
        "dbackup3.session", token,
        path="/", httponly=True, samesite="Lax",
        secure=request.is_secure(),
        max_age=8 * 3600,
    )
    return resp


@login_required
@require_http_methods(["POST"])
def api_platform_console_cred(request, pk):
    """为「免登录跳转」准备鼎甲登录材料（不发起登录）。

    背景：鼎甲会把会话与登录来源 IP 绑定，若由后端代登录，浏览器 IP 与服务端
    IP 不一致，会被判为「Session IP address differs」而拒绝。因此登录请求必须
    由浏览器自己发出。

    但浏览器侧无法完成鼎甲的 RSA/PKCS1v15 加密（WebCrypto 只支持 OAEP），
    所以这里在后端用平台公钥把密码加密、并把签名算好，前端拿到密文后直接
    POST /d2/r/v2/user/logon 即可。challenge 可跨会话复用（已实测）。
    """
    import base64
    import hashlib

    import requests
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    from backup.models import DbackupPlatform

    p = DbackupPlatform.objects.filter(pk=pk).first()
    if p is None:
        return JsonResponse({"code": 1, "msg": "平台配置不存在"}, status=404)

    base = (p.base_url or "").rstrip("/")
    pwd = p.get_password() or ""
    if not base or not pwd:
        return JsonResponse({"code": 1, "msg": "平台地址或密码为空"}, status=200)

    try:
        s = requests.Session()
        s.verify = bool(p.verify_ssl)
        pk_pem = s.get(base + "/d2/r/v2/server/public_key", timeout=15).json()
        if "BEGIN" not in pk_pem:
            pk_pem = "-----BEGIN PUBLIC KEY-----\n%s\n-----END PUBLIC KEY-----" % pk_pem
        pub = serialization.load_pem_public_key(pk_pem.encode())
        challenge = s.get(base + "/d2/r/v2/host/challenge", timeout=15).json()["challenge"]
        enc = base64.b64encode(
            pub.encrypt(pwd.encode(), padding.PKCS1v15())
        ).decode()
        sig = hashlib.sha256((challenge + pwd).encode()).hexdigest() + challenge
    except Exception as exc:  # noqa: BLE001
        return JsonResponse({"code": 1, "msg": "获取登录材料失败：%s" % exc}, status=200)

    return JsonResponse({
        "code": 0,
        "msg": "ok",
        "data": {
            "username": p.username or "",
            "password": enc,
            "signature": sig,
            "base_url": base,
        },
    })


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


# ---------------------------------------------------------------------------
# ITSM 系统（itsm-云管平台）对接配置
# ---------------------------------------------------------------------------
def _itsm_dict(cfg, obj=None):
    """序列化 ITSM 配置（不返回明文密码，只返回口令形态自检结果）。"""
    from backup.itsm import password_report
    try:
        pwd_info = password_report(cfg.get("password"))
    except Exception:                                    # noqa: BLE001
        pwd_info = None
    return {
        "address": cfg.get("address") or "",
        "username": cfg.get("username") or "",
        "timeout": int(cfg.get("timeout") or 10),
        "login_port": int(cfg.get("login_port") or 8085),
        "api_port": int(cfg.get("api_port") or 8080),
        "model_id": cfg.get("model_id") or "",
        "has_password": bool(cfg.get("password")),
        "password_info": pwd_info,
        "app_count": obj.app_count if obj else 0,
        "app_synced_at": obj.app_synced_at if obj else None,
        "app_sync_msg": obj.app_sync_msg if obj else "",
        "status": obj.status if obj else "unknown",
        "status_text": obj.get_status_display() if obj else "未检测",
        "status_msg": obj.status_msg if obj else "",
        "last_test": obj.last_test if obj else None,
        "updated_at": obj.updated_at if obj else None,
    }


@login_required
def api_itsm_config(request):
    """ITSM 对接配置读取 / 保存（全局单条，密码加密存储）。"""
    from backup.itsm import get_config
    from backup.models import ItsmConfig

    if request.method == "GET":
        cfg = get_config()
        return JsonResponse({"code": 0, "data": _itsm_dict(cfg, cfg.get("obj"))})

    try:
        payload = json.loads(request.body or b"{}")
    except ValueError:
        return JsonResponse({"code": 1, "msg": "请求参数格式错误"})

    from backup.itsm import merge
    cfg = get_config()
    merged = merge(cfg, payload)
    if not merged.get("address"):
        return JsonResponse({"code": 1, "msg": "请填写 ITSM 地址"})

    obj = cfg.get("obj") or ItsmConfig()
    old_addr = (obj.address or "") if obj.pk else ""
    obj.address = merged.get("address") or ""
    obj.username = merged.get("username") or ""
    obj.timeout = int(merged.get("timeout") or 10)
    obj.login_port = int(merged.get("login_port") or 8085)
    obj.api_port = int(merged.get("api_port") or 8080)
    obj.model_id = merged.get("model_id") or ""
    pwd_changed = bool(payload.get("password"))
    if pwd_changed:  # 密码留空表示不修改
        obj.set_password(payload["password"])
    if obj.address != old_addr or pwd_changed:
        # 地址或密码变了后旧的测试结论不再可信
        obj.status = "unknown"
        obj.status_msg = ""
    obj.save()

    cfg = get_config()
    return JsonResponse({
        "code": 0,
        "data": _itsm_dict(cfg, cfg.get("obj")),
        "msg": "ITSM 对接配置已保存",
    })


@login_required
@require_http_methods(["POST"])
def api_itsm_test(request):
    """用当前配置（可带未保存的表单参数）测试 ITSM 服务连通性。"""
    from backup.itsm import get_config, merge, test_connection

    try:
        payload = json.loads(request.body or b"{}")
    except ValueError:
        payload = {}

    cfg = get_config()
    merged = merge(cfg, payload)
    ok, msg = test_connection(merged)

    # 仅在用已保存配置测试时回写状态，避免表单草稿把正式配置标记成失败
    obj = cfg.get("obj")
    if obj is not None and payload.get("address") is None:
        obj.mark_test(ok, msg)
    from backup.itsm import password_report
    try:
        pwd_info = password_report(merged.get("password"), merged)
    except Exception:                                    # noqa: BLE001
        pwd_info = None
    return JsonResponse({"code": 0 if ok else 1, "msg": msg,
                         "data": {"ok": ok, "password_info": pwd_info}})


# ---------------------------------------------------------------------------
# ITSM CMDB 应用系统（每天同步一次）
# ---------------------------------------------------------------------------
APP_SYSTEM_LIMIT = 2000      # 单次返回给前端的最大条数（前端本地筛选/分页）


@login_required
def api_app_systems(request):
    """ITSM CMDB「应用系统」清单：列表 + 动态列 + 同步信息。"""
    from django.db.models import Q

    from backup.itsm import build_columns, detect_keys, get_config
    from backup.models import ItsmAppSystem

    cfg = get_config()
    obj = cfg.get("obj")

    # brief=1：只回名称/编码（策略详情的「应用系统」候选名，避免拉全量属性）
    if request.GET.get("brief"):
        items = [{"id": o.id, "name": o.name or "", "code": o.code or ""}
                 for o in ItsmAppSystem.objects.all()[:APP_SYSTEM_LIMIT]]
        return JsonResponse({"code": 0, "data": {
            "items": items, "total": ItsmAppSystem.objects.count(),
            "app_synced_at": obj.app_synced_at if obj else None,
        }})

    q = (request.GET.get("q") or "").strip()
    qs = ItsmAppSystem.objects.all()
    if q:
        qs = qs.filter(Q(name__icontains=q) | Q(code__icontains=q)
                       | Q(attributes__icontains=q))
    filtered = qs.count()
    objs = list(qs[:APP_SYSTEM_LIMIT])
    flats = [o.attrs() for o in objs]
    name_key, code_key = detect_keys(flats) if flats else ("", "")

    # 固定列：名称 / 运维A角 / 系统状态 / 数据备份设备 / 数据备份能力（其余属性在行展开详情里看）
    A_ROLE_KEY = "properties.maintainARole.name"
    STATUS_KEY = "properties.systemStatus"
    DEVICE_KEY = "properties.backupDevice"
    CAP_KEY = "properties.databackupCapability"
    columns = [
        {"key": "name", "label": "名称", "count": len(flats)},
        {"key": A_ROLE_KEY, "label": "运维A角",
         "count": sum(1 for f in flats if f.get(A_ROLE_KEY))},
        {"key": STATUS_KEY, "label": "系统状态",
         "count": sum(1 for f in flats if f.get(STATUS_KEY))},
        {"key": DEVICE_KEY, "label": "数据备份设备",
         "count": sum(1 for f in flats if f.get(DEVICE_KEY))},
        {"key": CAP_KEY, "label": "数据备份能力",
         "count": sum(1 for f in flats if f.get(CAP_KEY))},
    ]
    # 是否包含用户信息 / 是否重要系统（CMDB 里为「是/否」文本）
    for key, label in (("properties.isIncludeCustomInfo", "是否包含用户信息"),
                       ("properties.isImportantSystem", "是否重要系统")):
        columns.append({"key": key, "label": label,
                        "count": sum(1 for f in flats if f.get(key))})
    total_keys = len({k for f in flats for k in f}) if flats else 0

    items = [{
        "id": o.id,
        "instance_id": o.instance_id,
        "name": o.name or "",
        "code": o.code or "",
        "values": flats[i],
        "synced_at": o.synced_at,
    } for i, o in enumerate(objs)]

    return JsonResponse({"code": 0, "data": {
        "items": items,
        "total": ItsmAppSystem.objects.count(),
        "filtered": filtered,
        "columns": columns,
        "total_keys": total_keys,
        "name_key": name_key,
        "code_key": code_key,
        "truncated": filtered > APP_SYSTEM_LIMIT,
        "limit": APP_SYSTEM_LIMIT,
        "app_count": obj.app_count if obj else 0,
        "app_synced_at": obj.app_synced_at if obj else None,
        "app_sync_msg": obj.app_sync_msg if obj else "",
        "source": {"address": cfg.get("address") or "",
                   "model_id": cfg.get("model_id") or ""},
    }})


@login_required
@require_http_methods(["POST"])
def api_app_system_sync(request):
    """手动触发一次 ITSM CMDB 应用系统同步（后台执行 sync_itsm.py）。"""
    from backup.itsm import get_config

    cfg = get_config()
    if not (cfg.get("address") or "").strip():
        return JsonResponse({"code": 1, "msg": "请先在下方填写并保存 ITSM 地址"})
    if not cfg.get("password"):
        return JsonResponse({"code": 1, "msg": "请先填写并保存 ITSM 认证密码"})

    try:
        with open(SYNC_LOG, "ab") as fh:
            fh.write("\n===== 手动触发 ITSM 应用系统同步 =====\n".encode("utf-8"))
            fh.flush()
            subprocess.Popen([sys.executable, ITSM_SYNC_SCRIPT],
                             cwd=str(settings.BASE_DIR),
                             stdout=fh, stderr=subprocess.STDOUT,
                             start_new_session=True)
    except Exception as exc:  # noqa: BLE001
        return JsonResponse({"code": 1, "msg": "启动同步失败：%s" % exc})

    return JsonResponse({"code": 0,
                         "msg": "已启动应用系统同步，稍后刷新查看结果（也可看「数据同步日志」）"})


BK_LIMIT = 5000  # 备份属性单次返回上限（前端本地筛选）


@login_required
def api_itsm_backupinfo(request):
    """ITSM「统一备份属性」数据集清单（每天自动同步，读本地库）。"""
    from django.db.models import Q

    from backup.itsm import get_config
    from backup.models import ItsmBackupRecord

    q = (request.GET.get("q") or "").strip()
    qs = ItsmBackupRecord.objects.all()
    if q:
        qs = qs.filter(
            Q(application__icontains=q) | Q(ip__icontains=q)
            | Q(catalogue__icontains=q) | Q(strategyname__icontains=q)
            | Q(systemadmin__icontains=q) | Q(deposit__icontains=q))
    filtered = qs.count()
    objs = list(qs[:BK_LIMIT])

    all_rows = ItsmBackupRecord.objects.all()
    total = all_rows.count()
    apps = set()
    model_cnt = {}
    forever = 0
    for o in all_rows:
        if o.application:
            apps.add(o.application)
        if o.modeltype:
            model_cnt[o.modeltype] = model_cnt.get(o.modeltype, 0) + 1
        if (o.savetime or "").strip() in ("永久", "永久保存"):
            forever += 1
    model_top = sorted(model_cnt.items(), key=lambda kv: -kv[1])

    cfg = get_config()
    obj = cfg.get("obj")
    return JsonResponse({"code": 0, "data": {
        "items": [{
            "id": o.id,
            "uuid": o.uuid,
            "application": o.application,
            "level": o.level,
            "ip": o.ip,
            "catalogue": o.catalogue,
            "savetime": o.savetime,
            "frequency": o.frequency,
            "strategyname": o.strategyname,
            "modeltype": o.modeltype,
            "deposit": o.deposit,
            "systemadmin": o.systemadmin,
            "starttime": o.starttime,
            "endtime": o.endtime,
            "applyworknumber": o.applyworknumber,
            "cancelworknumber": o.cancelworknumber,
        } for o in objs],
        "total": total,
        "filtered": filtered,
        "truncated": filtered > BK_LIMIT,
        "summary": {
            "total": total,
            "apps": len(apps),
            "forever": forever,
            "models": model_top[:8],
        },
        "bk_count": obj.bk_count if obj else 0,
        "bk_synced_at": obj.bk_synced_at if obj else None,
        "bk_sync_msg": obj.bk_sync_msg if obj else "",
        "source": {"address": cfg.get("address") or ""},
    }})


@login_required
@require_http_methods(["POST"])
def api_itsm_backupinfo_sync(request):
    """手动触发一次 ITSM 同步（脚本同时刷新应用系统 + 备份属性）。"""
    from backup.itsm import get_config

    cfg = get_config()
    if not (cfg.get("address") or "").strip():
        return JsonResponse({"code": 1, "msg": "请先在「系统设置 · ITSM 对接」填写并保存地址"})
    if not cfg.get("password"):
        return JsonResponse({"code": 1, "msg": "请先填写并保存 ITSM 认证密码"})

    try:
        with open(SYNC_LOG, "ab") as fh:
            fh.write("\n===== 手动触发 ITSM 备份属性同步 =====\n".encode("utf-8"))
            fh.flush()
            subprocess.Popen([sys.executable, ITSM_SYNC_SCRIPT],
                             cwd=str(settings.BASE_DIR),
                             stdout=fh, stderr=subprocess.STDOUT,
                             start_new_session=True)
    except Exception as exc:  # noqa: BLE001
        return JsonResponse({"code": 1, "msg": "启动同步失败：%s" % exc})

    return JsonResponse({"code": 0,
                         "msg": "已启动同步，稍后刷新查看结果（也可看「数据同步日志」）"})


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
            backup_type=f.get("backup_type") or "完全备份",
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


# ------------------------- 平台用户管理（仅超级管理员可用） -------------------------


def _admin_denied(request):
    """非超级管理员返回拒绝响应，允许则返回 None。"""
    if not request.user.is_superuser:
        return JsonResponse({"code": 1, "msg": "无权限：仅超级管理员可管理用户"})
    return None


def _fmt_local(dt):
    """数据库时间转北京时间字符串（空值返回空串）。"""
    if not dt:
        return ""
    try:
        return timezone.localtime(dt, DASHBOARD_TZ).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return dt.strftime("%Y-%m-%d %H:%M:%S")


@login_required
def api_users(request):
    """用户清单（不返回任何密码信息）。"""
    from django.contrib.auth.models import User

    from .permissions import readonly_user_ids

    denied = _admin_denied(request)
    if denied:
        return denied
    ro_ids = readonly_user_ids()
    rows = []
    for u in User.objects.order_by("id"):
        rows.append({
            "id": u.id,
            "username": u.username,
            "email": u.email or "",
            "is_active": u.is_active,
            "is_superuser": u.is_superuser,
            "is_readonly": (u.id in ro_ids) and not u.is_superuser,
            "is_self": u.id == request.user.id,
            "last_login": _fmt_local(u.last_login),
            "date_joined": _fmt_local(u.date_joined),
        })
    return JsonResponse({"code": 0, "data": rows})


@login_required
@require_http_methods(["POST"])
def api_user_create(request):
    """新增用户：username / password / is_superuser（可选，超级管理员）/ is_readonly（可选，只读）。"""
    from django.contrib.auth.models import User

    from .permissions import set_readonly

    denied = _admin_denied(request)
    if denied:
        return denied
    try:
        f = json.loads(request.body or "{}")
    except Exception:
        return JsonResponse({"code": 1, "msg": "请求参数格式错误"})

    username = (f.get("username") or "").strip()
    password = f.get("password") or ""
    is_admin = bool(f.get("is_superuser"))
    is_ro = bool(f.get("is_readonly"))
    if not username:
        return JsonResponse({"code": 1, "msg": "请填写用户名"})
    if len(username) > 150 or any(c.isspace() for c in username):
        return JsonResponse({"code": 1, "msg": "用户名不能含空格，且不超过 150 字符"})
    if len(password) < 6:
        return JsonResponse({"code": 1, "msg": "密码至少 6 位"})
    if is_admin and is_ro:
        return JsonResponse({"code": 1, "msg": "超级管理员不能同时设为只读账号"})
    if User.objects.filter(username__iexact=username).exists():
        return JsonResponse({"code": 1, "msg": "用户名已存在"})

    try:
        new_user = User.objects.create_user(username=username, password=password)
        if is_admin:
            new_user.is_staff = True
            new_user.is_superuser = True
            new_user.save(update_fields=["is_staff", "is_superuser"])
        elif is_ro:
            set_readonly(new_user, True)
    except Exception as exc:
        return JsonResponse({"code": 1, "msg": "创建失败：%s" % exc})
    role = "超级管理员" if is_admin else ("只读用户" if is_ro else "普通用户")
    return JsonResponse({"code": 0, "data": {"id": new_user.id, "username": new_user.username,
                                             "is_readonly": is_ro and not is_admin},
                         "msg": "%s %s 已创建" % (role, new_user.username)})


@login_required
@require_http_methods(["POST"])
def api_user_toggle(request, pk):
    """启用 / 禁用用户：不能操作当前登录账号，超级管理员账号不允许禁用。"""
    from django.contrib.auth.models import User

    denied = _admin_denied(request)
    if denied:
        return denied
    try:
        target = User.objects.get(pk=pk)
    except User.DoesNotExist:
        return JsonResponse({"code": 1, "msg": "用户不存在"})

    if target.id == request.user.id:
        return JsonResponse({"code": 1, "msg": "不能启用/禁用当前登录账号"})
    if target.is_active and target.is_superuser:
        return JsonResponse({"code": 1, "msg": "超级管理员账号不允许禁用"})

    target.is_active = not target.is_active
    target.save(update_fields=["is_active"])
    return JsonResponse({"code": 0, "data": {"id": target.id, "is_active": target.is_active},
                         "msg": "用户 %s 已%s" % (target.username,
                                                  "启用" if target.is_active else "禁用")})


@login_required
@require_http_methods(["POST"])
def api_user_password(request, pk):
    """修改指定用户密码：password（至少 6 位）。"""
    from django.contrib.auth.models import User

    denied = _admin_denied(request)
    if denied:
        return denied
    try:
        f = json.loads(request.body or "{}")
    except Exception:
        return JsonResponse({"code": 1, "msg": "请求参数格式错误"})
    password = f.get("password") or ""
    if len(password) < 6:
        return JsonResponse({"code": 1, "msg": "密码至少 6 位"})
    try:
        target = User.objects.get(pk=pk)
    except User.DoesNotExist:
        return JsonResponse({"code": 1, "msg": "用户不存在"})

    target.set_password(password)
    target.save(update_fields=["password"])
    # 修改的是当前登录账号时保持会话有效，避免被踢出登录
    if target.id == request.user.id:
        from django.contrib.auth import update_session_auth_hash
        update_session_auth_hash(request, target)
    return JsonResponse({"code": 0, "data": {"id": target.id},
                         "msg": "用户 %s 的密码已更新" % target.username})


@login_required
@require_http_methods(["POST"])
def api_user_readonly(request, pk):
    """设置 / 取消只读用户：readonly（true 为只读）。

    只读账号仅能查看平台数据，任何写请求都会被中间件拦截。
    """
    from django.contrib.auth.models import User

    from .permissions import is_readonly, set_readonly

    denied = _admin_denied(request)
    if denied:
        return denied
    try:
        f = json.loads(request.body or "{}")
    except Exception:
        return JsonResponse({"code": 1, "msg": "请求参数格式错误"})
    try:
        target = User.objects.get(pk=pk)
    except User.DoesNotExist:
        return JsonResponse({"code": 1, "msg": "用户不存在"})

    if target.is_superuser:
        return JsonResponse({"code": 1, "msg": "超级管理员不能设为只读账号"})
    if target.id == request.user.id:
        return JsonResponse({"code": 1, "msg": "不能修改当前登录账号的只读配置"})

    want = bool(f.get("readonly"))
    if want == is_readonly(target):
        return JsonResponse({"code": 1, "msg": "用户 %s 已是%s"
                             % (target.username, "只读账号" if want else "普通账号")})
    set_readonly(target, want)
    return JsonResponse({"code": 0, "data": {"id": target.id, "is_readonly": want},
                         "msg": "用户 %s 已设为%s" % (target.username,
                                                      "只读账号" if want else "普通账号（可编辑）")})


# ---------------------------------------------------------------------------
# 平台巡检 & 监控报表
# ---------------------------------------------------------------------------

def _cn_window(days):
    """近 N 天（含今天）北京时间窗口：返回 (start_utc, dates, full_dates)。"""
    now_cn = timezone.localtime(timezone.now(), DASHBOARD_TZ)
    start_cn = (now_cn - timedelta(days=days - 1)).replace(
        hour=0, minute=0, second=0, microsecond=0)
    dates = [(start_cn + timedelta(days=i)).strftime("%m-%d") for i in range(days)]
    full_dates = [(start_cn + timedelta(days=i)).strftime("%Y-%m-%d") for i in range(days)]
    return start_cn.astimezone(timezone.utc), dates, full_dates


def _fmt_dt(dt):
    return timezone.localtime(dt, DASHBOARD_TZ).strftime("%Y-%m-%d %H:%M") if dt else "-"


@login_required
def api_inspection(request):
    """平台巡检：策略健康 / 近24h作业 / 异常清单 / 久未执行 / 告警 / 平台连接 + 自动结论。"""
    from django.db.models import Sum
    from django.db.models.functions import TruncDate

    from backup.models import BackupJobRun, BackupPolicy, DbackupAlert, DbackupPlatform
    from backup.platform import RUN_FAILED_STATES, RUN_SUCCESS_STATES

    now = timezone.now()
    ok_states = sorted(RUN_SUCCESS_STATES)
    fail_states = sorted(RUN_FAILED_STATES)
    online_states = ("idle", "running", "completed", "ok")
    offline_states = ("disabled", "paused", "canceled", "not_scheduled")

    platforms = [{
        "id": p["id"], "name": p["name"], "status": p["status"],
        "status_msg": p["status_msg"] or "-",
        "last_check": _fmt_dt(p["last_check"]), "last_sync": _fmt_dt(p["last_sync"]),
    } for p in DbackupPlatform.objects.filter(enabled=True).values(
        "id", "name", "status", "status_msg", "last_check", "last_sync")]

    pol_total = BackupPolicy.objects.count()
    pol_online = BackupPolicy.objects.filter(status__in=online_states).count()
    pol_never = BackupPolicy.objects.filter(
        last_run__isnull=True).exclude(status__in=offline_states).count()
    stale_edge = now - timedelta(hours=48)
    pol_stale_rows = (BackupPolicy.objects.filter(status__in=online_states)
                      .filter(last_run__lt=stale_edge)
                      .select_related("platform").order_by("last_run")[:20])
    pol_stale = [{"name": p.name, "app_system": p.app_system or "-",
                  "platform": p.platform.name if p.platform else "-",
                  "status": p.status, "last_run": _fmt_dt(p.last_run)}
                 for p in pol_stale_rows]

    qs24 = BackupJobRun.objects.filter(start_time__gte=now - timedelta(hours=24))
    r_total = qs24.count()
    r_success = qs24.filter(state__in=ok_states).count()
    r_failed = qs24.filter(state__in=fail_states).count()
    r_running = max(r_total - r_success - r_failed, 0)
    r_rate = round(r_success * 100.0 / r_total, 1) if r_total else 0.0
    r_size = qs24.aggregate(s=Sum("backup_set_size"))["s"] or 0

    failed_rows = (qs24.filter(state__in=fail_states)
                   .select_related("policy", "policy__platform")
                   .order_by("-start_time")[:20])
    failed_list = [{"policy": r.policy.name, "app_system": r.policy.app_system or "-",
                    "platform": r.policy.platform.name if r.policy.platform else "-",
                    "state": r.state, "start_time": _fmt_dt(r.start_time),
                    "duration": r.duration} for r in failed_rows]

    a24 = DbackupAlert.objects.filter(created_on__gte=now - timedelta(hours=24))
    level_counts = {}
    for lv in a24.values_list("level", flat=True):
        key = lv or "INFO"
        level_counts[key] = level_counts.get(key, 0) + 1
    a_total = a24.count()
    a_bad = sum(v for k, v in level_counts.items() if k in ("WARNING", "ERROR", "CRITICAL", "EMERGENCY"))
    alert_rows = (a24.order_by("-created_on")[:10])
    alert_list = [{"time": _fmt_dt(x.created_on), "level": x.level or "INFO",
                   "job": x.job_name or "-", "host": x.host_name or "-",
                   "message": (x.message or "")[:200]} for x in alert_rows]

    # 近7天执行趋势（巡检页迷你图）
    start_utc, dates, full_dates = _cn_window(7)
    trend = []
    day_expr = TruncDate("start_time", tzinfo=DASHBOARD_TZ)
    rows = (BackupJobRun.objects.filter(start_time__gte=start_utc)
            .annotate(day=day_expr).values("day")
            .annotate(total=Sum(1)))
    from django.db.models import Q
    suc_rows = {r["day"]: r["n"] for r in (
        BackupJobRun.objects.filter(start_time__gte=start_utc, state__in=ok_states)
        .annotate(day=day_expr).values("day").annotate(n=Sum(1)))}
    fail_rows = {r["day"]: r["n"] for r in (
        BackupJobRun.objects.filter(start_time__gte=start_utc, state__in=fail_states)
        .annotate(day=day_expr).values("day").annotate(n=Sum(1)))}
    total_rows = {r["day"]: r["total"] for r in rows}
    for i, fd in enumerate(full_dates):
        import datetime as _dt
        d = _dt.date.fromisoformat(fd)
        t = total_rows.get(d, 0)
        s = suc_rows.get(d, 0)
        f = fail_rows.get(d, 0)
        trend.append({"date": dates[i], "full_date": fd, "total": t,
                      "success": s, "failed": f,
                      "rate": round(s * 100.0 / t, 1) if t else 0.0})

    # 巡检结论
    checks = []
    if r_total == 0:
        checks.append({"level": "warn", "text": "近24小时无备份执行记录，请确认平台同步与作业调度是否正常"})
    else:
        if r_rate >= 99:
            checks.append({"level": "ok", "text": "近24小时作业成功率 %s%%（%s/%s），正常" % (r_rate, r_success, r_total)})
        elif r_rate >= 90:
            checks.append({"level": "warn", "text": "近24小时作业成功率 %s%%（%s/%s），失败 %s 个，建议核查" % (r_rate, r_success, r_total, r_failed)})
        else:
            checks.append({"level": "fail", "text": "近24小时作业成功率仅 %s%%（%s/%s），失败 %s 个，需立即处理" % (r_rate, r_success, r_total, r_failed)})
    checks.append({"level": "ok" if pol_never == 0 else "warn",
                   "text": "在线策略中 %s 个从未执行过备份" % pol_never if pol_never else "在线策略均有执行记录"})
    checks.append({"level": "warn" if pol_stale else "ok",
                   "text": ("在线策略中 %s 个超过48小时未执行（最久：%s）" % (len(pol_stale), pol_stale[0]["name"] if pol_stale else "-"))
                   if pol_stale else "在线策略均在48小时内有执行记录"})
    checks.append({"level": "fail" if a_bad > 0 else "ok",
                   "text": "近24小时告警 %s 条（WARNING 及以上 %s 条）" % (a_total, a_bad) if a_total else "近24小时无告警"})
    bad_platforms = [p for p in platforms if p["status"] not in ("online", "ok")]
    checks.append({"level": "fail" if bad_platforms else "ok",
                   "text": "平台连接异常：%s" % "、".join(p["name"] for p in bad_platforms) if bad_platforms
                   else "全部启用平台连接正常（%s 个）" % len(platforms)})
    # 存储服务器带外巡检（取上次探测结果）
    try:
        from backup.models import StorageServerOOB
        _oob_qs = StorageServerOOB.objects.exclude(oob_address="")
        _oob_total = _oob_qs.count()
        if _oob_total:
            _oob_bad = _oob_qs.exclude(check_state="ok").count()
            _oob_checked = _oob_qs.exclude(checked_at=None).count()
            if not _oob_checked:
                checks.append({"level": "warn",
                               "text": "%s 台存储服务器已登记带外地址，尚未执行带外巡检" % _oob_total})
            elif _oob_bad:
                checks.append({"level": "fail",
                               "text": "带外巡检 %s/%s 台异常（不可达/账号错误/硬件告警），详见每日巡检报告·硬件健康度" % (_oob_bad, _oob_total)})
            else:
                checks.append({"level": "ok",
                               "text": "存储服务器带外巡检 %s 台全部正常" % _oob_total})
    except Exception:  # noqa: BLE001
        pass

    level = "ok"
    if any(c["level"] == "fail" for c in checks):
        level = "fail"
    elif any(c["level"] == "warn" for c in checks):
        level = "warn"
    return JsonResponse({
        "code": 0,
        "data": {
            "checked_at": _fmt_dt(now),
            "platforms": platforms,
            "policy": {"total": pol_total, "online": pol_online,
                       "offline": pol_total - pol_online, "never_run": pol_never},
            "runs24h": {"total": r_total, "success": r_success, "failed": r_failed,
                        "running": r_running, "rate": r_rate, "size": r_size},
            "failed_list": failed_list,
            "pol_stale": pol_stale,
            "alerts24h": {"total": a_total, "bad": a_bad, "levels": level_counts,
                          "list": alert_list},
            "trend7": trend,
            "checks": checks,
            "level": level,
        },
    })


@login_required
def api_reports(request):
    """监控报表：近14天执行趋势/数据量、近30天 Top 应用/存储池/失败作业、类型分布。"""
    from django.db.models import Count, Sum

    from backup.models import BackupJobRun, DbackupAlert
    from backup.platform import RUN_FAILED_STATES, RUN_SUCCESS_STATES

    now = timezone.now()
    ok_states = sorted(RUN_SUCCESS_STATES)
    fail_states = sorted(RUN_FAILED_STATES)
    from django.db.models.functions import TruncDate
    day_expr = TruncDate("start_time", tzinfo=DASHBOARD_TZ)

    start14, dates, full_dates = _cn_window(14)
    qs14 = BackupJobRun.objects.filter(start_time__gte=start14)
    total_rows = {r["day"]: r["n"] for r in qs14.annotate(day=day_expr).values("day").annotate(n=Count("id"))}
    suc_rows = {r["day"]: r["n"] for r in qs14.filter(state__in=ok_states).annotate(day=day_expr).values("day").annotate(n=Count("id"))}
    fail_rows = {r["day"]: r["n"] for r in qs14.filter(state__in=fail_states).annotate(day=day_expr).values("day").annotate(n=Count("id"))}
    size_rows = {r["day"]: r["s"] or 0 for r in qs14.annotate(day=day_expr).values("day").annotate(s=Sum("backup_set_size"))}
    import datetime as _dt
    trend = []
    for i, fd in enumerate(full_dates):
        d = _dt.date.fromisoformat(fd)
        t = total_rows.get(d, 0)
        trend.append({"date": dates[i], "full_date": fd, "total": t,
                      "success": suc_rows.get(d, 0), "failed": fail_rows.get(d, 0),
                      "size": size_rows.get(d, 0),
                      "rate": round(suc_rows.get(d, 0) * 100.0 / t, 1) if t else 0.0})

    a_start, a_dates, a_full = _cn_window(14)
    aqs = DbackupAlert.objects.filter(created_on__gte=a_start)
    aday_expr = TruncDate("created_on", tzinfo=DASHBOARD_TZ)
    alert_trend = {r["day"]: r["n"] for r in aqs.annotate(day=aday_expr).values("day").annotate(n=Count("id"))}
    alert_trend_list = [{"date": a_dates[i], "full_date": a_full[i],
                         "count": alert_trend.get(_dt.date.fromisoformat(a_full[i]), 0)}
                        for i in range(len(a_full))]

    start30 = (now - timedelta(days=29)).replace(hour=0, minute=0, second=0, microsecond=0)
    start30 = timezone.localtime(now, DASHBOARD_TZ).replace(
        hour=0, minute=0, second=0, microsecond=0) - timedelta(days=29)
    start30 = start30.astimezone(timezone.utc)
    qs30 = BackupJobRun.objects.filter(start_time__gte=start30).select_related("policy")

    type_dist = {}
    for st in qs30.values_list("subtype", flat=True):
        type_dist[st or "full"] = type_dist.get(st or "full", 0) + 1

    app_agg = {}
    for r in qs30.values("policy__app_system", "policy__name").annotate(
            n=Count("id"), s=Sum("backup_set_size")):
        app = r["policy__app_system"] or "未关联应用系统"
        rec = app_agg.setdefault(app, {"jobs": 0, "size": 0})
        rec["jobs"] += r["n"]
        rec["size"] += r["s"] or 0
    top_apps = sorted(({"app": k, "jobs": v["jobs"], "size": v["size"]}
                       for k, v in app_agg.items()), key=lambda x: -x["size"])[:10]

    pool_agg = {}
    for r in qs30.values("pool_name").annotate(n=Count("id"), s=Sum("storage_size")):
        pool = r["pool_name"] or "未指定存储池"
        rec = pool_agg.setdefault(pool, {"jobs": 0, "size": 0})
        rec["jobs"] += r["n"]
        rec["size"] += r["s"] or 0
    top_pools = sorted(({"pool": k, "jobs": v["jobs"], "size": v["size"]}
                        for k, v in pool_agg.items()), key=lambda x: -x["size"])[:10]

    fail_agg = {}
    for r in qs30.filter(state__in=fail_states).values("policy__name").annotate(n=Count("id")):
        fail_agg[r["policy__name"] or "-"] = r["n"]
    top_failed = sorted(({"policy": k, "count": v} for k, v in fail_agg.items()),
                        key=lambda x: -x["count"])[:10]

    return JsonResponse({
        "code": 0,
        "data": {
            "generated_at": _fmt_dt(now),
            "trend14": trend,
            "alert_trend": alert_trend_list,
            "type_dist": type_dist,
            "top_apps": top_apps,
            "top_pools": top_pools,
            "top_failed": top_failed,
        },
    })


# ---------------------------------------------------------------------------
# 每日巡检（按《鼎甲备份系统每日巡检方案》四大类 24 项，每天一份报告）
# ---------------------------------------------------------------------------

def _daily_report_brief(obj):
    return {
        "id": obj.id,
        "report_date": obj.report_date.strftime("%Y-%m-%d"),
        "level": obj.level,
        "summary": obj.summary,
        "source": obj.source,
        "source_text": "定时生成" if obj.source == "cron" else "手动生成",
        "cost_seconds": obj.cost_seconds,
        "generated_at": _fmt_dt(obj.generated_at),
        "mail_status": obj.mail_status,
    }


@login_required
def api_inspection_daily(request):
    """每日巡检：返回今日报告（含明细）+ 历史报告列表。"""
    from backup.models import InspectionReport
    from backup.inspection import load_payload

    today = timezone.localtime(timezone.now(), DASHBOARD_TZ).date().isoformat()
    objs = list(InspectionReport.objects.all()[:30])
    reports = [_daily_report_brief(o) for o in objs]

    today_obj = next((o for o in objs if o.report_date.isoformat() == today), None)
    today_brief = next((r for r in reports if r["report_date"] == today), None)
    payload = load_payload(today_obj) if today_obj else None
    return JsonResponse({"code": 0, "data": {
        "today": today,
        "today_report": today_brief,
        "today_payload": payload,
        "reports": reports,
    }})


@login_required
def api_inspection_daily_detail(request, pk):
    """查看某一份每日巡检报告的完整明细。"""
    from backup.models import InspectionReport
    from backup.inspection import load_payload

    obj = InspectionReport.objects.filter(pk=pk).first()
    if obj is None:
        return JsonResponse({"code": 1, "msg": "巡检报告不存在"})
    data = _daily_report_brief(obj)
    data["payload"] = load_payload(obj)
    return JsonResponse({"code": 0, "data": data})


@login_required
@require_http_methods(["POST"])
def api_inspection_daily_run(request):
    """立即生成当日每日巡检报告（同日重复生成则覆盖）。"""
    from backup.inspection import generate_and_save

    try:
        obj, data = generate_and_save(source="manual")
    except Exception as exc:  # noqa: BLE001
        return JsonResponse({"code": 1, "msg": "生成巡检报告失败：%s" % str(exc)[:200]})
    out = _daily_report_brief(obj)
    out["payload"] = data
    return JsonResponse({"code": 0, "data": out,
                         "msg": "巡检报告已生成（%s）" % data["level_text"]})


@login_required
@require_http_methods(["POST"])
def api_inspection_daily_mail(request, pk):
    """把某份每日巡检报告发送给系统管理员（收件人取邮件配置的默认收件人）。

    本期邮件为手动触发：定时任务只生成报告，不自动发信。
    """
    from backup import mailer
    from backup.models import InspectionReport
    from backup.inspection import load_payload, render_report_mail

    obj = InspectionReport.objects.filter(pk=pk).first()
    if obj is None:
        return JsonResponse({"code": 1, "msg": "巡检报告不存在"})

    subject, html = render_report_mail(load_payload(obj))
    try:
        to_list = mailer.send(subject, html, html=True)
    except Exception as exc:  # noqa: BLE001
        obj.mail_status = ("发送失败：%s" % str(exc))[:200]
        obj.save(update_fields=["mail_status"])
        return JsonResponse({"code": 1, "msg": "发送失败：%s" % str(exc)[:200],
                             "data": {"mail_status": obj.mail_status}})

    obj.mail_status = ("已发送至 %s（%s）" % (
        "、".join(to_list),
        timezone.localtime(timezone.now(), DASHBOARD_TZ).strftime("%m-%d %H:%M")))[:200]
    obj.mail_sent_at = timezone.now()
    obj.save(update_fields=["mail_status", "mail_sent_at"])
    return JsonResponse({"code": 0, "msg": "已发送至 %s" % "、".join(to_list),
                         "data": {"to": to_list, "mail_status": obj.mail_status}})


@login_required
def api_storage_oob(request):
    """存储服务器带外信息（本系统登记）：GET 全量、POST 保存一条。

    按 (platform_id, server_uuid) 对应磁盘资源页存储服务器行；
    只读账号 POST 会被全局中间件拦截。
    """
    from backup.models import StorageServerOOB

    if request.method == "POST":
        try:
            body = json.loads(request.body.decode("utf-8") or "{}")
        except Exception:  # noqa: BLE001
            return JsonResponse({"code": 1, "msg": "请求体格式错误"}, status=400)
        pid = body.get("platform_id")
        suuid = (body.get("server_uuid") or "").strip()
        if pid is None or not suuid:
            return JsonResponse({"code": 1, "msg": "缺少 platform_id 或 server_uuid"}, status=400)
        StorageServerOOB.objects.update_or_create(
            platform_id=pid, server_uuid=suuid,
            defaults={
                "server_name": body.get("server_name") or "",
                "oob_address": (body.get("oob_address") or "").strip(),
                "oob_username": (body.get("oob_username") or "").strip(),
                "oob_password": body.get("oob_password") or "",
            })
        return JsonResponse({"code": 0})

    rows = []
    for r in StorageServerOOB.objects.all():
        rows.append({
            "platform_id": r.platform_id,
            "server_uuid": r.server_uuid,
            "server_name": r.server_name,
            "oob_address": r.oob_address,
            "oob_username": r.oob_username,
            "oob_password": r.oob_password,
            "updated_at": timezone.localtime(r.updated_at).strftime("%Y-%m-%d %H:%M") if r.updated_at else "-",
        })
    return JsonResponse({"code": 0, "data": rows})


# ---------------------------------------------------------------------------
# 存储服务器带外巡检（探测逻辑在 backup/oob_check.py，实时巡检与每日报告共用）
# ---------------------------------------------------------------------------

@login_required
def api_oob_check(request):
    """存储服务器带外巡检：对已登记带外地址的行做可达性/登录/硬件健康探测。

    GET ?refresh=1 强制重测；否则若从未巡检过则自动执行一次。
    结果持久化在 StorageServerOOB.checked_at/check_state/check_detail。
    """
    import json as _json
    from concurrent.futures import ThreadPoolExecutor, as_completed

    from django.utils import timezone as _tz

    from backup.models import StorageServerOOB

    rows = list(StorageServerOOB.objects.exclude(oob_address=""))
    need = (request.GET.get("refresh") == "1") or any(not r.checked_at for r in rows)
    if need and rows:
        from backup.oob_check import check_rows
        check_rows(rows)

    data = []
    for r in rows:
        try:
            detail = _json.loads(r.check_detail) if r.check_detail else {}
        except Exception:  # noqa: BLE001
            detail = {}
        data.append({
            "platform_id": r.platform_id,
            "server_uuid": r.server_uuid,
            "server_name": r.server_name,
            "oob_address": r.oob_address,
            "oob_username": r.oob_username,
            "state": r.check_state or "unknown",
            "detail": detail,
            "checked_at": _tz.localtime(r.checked_at).strftime("%Y-%m-%d %H:%M:%S") if r.checked_at else "",
        })
    registered = StorageServerOOB.objects.count()
    summary = {
        "registered": registered,
        "checked": len(data),
        "ok": sum(1 for d in data if d["state"] == "ok"),
        "warn": sum(1 for d in data if d["state"] == "warn"),
        "fail": sum(1 for d in data if d["state"] == "fail"),
    }
    return JsonResponse({"code": 0, "data": data, "summary": summary})
