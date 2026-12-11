# -*- coding: utf-8 -*-
"""每日巡检报告生成（对应《鼎甲备份系统每日巡检方案》）。

四大类、共 22 个巡检项：
    1. 平台软件健康度（6 项，含平台端口连通性）
    2. 硬件健康度（6 项，含存储服务器带外状态）
    3. 作业执行成功情况（6 项）
    4. 平台告警（4 项）

每项统一产出 {name, value, level, standard, detail}：
    level ∈ ok / warn / fail / unknown
汇总规则：任一 fail → fail；无 fail 有 warn → warn；全 ok → ok；全部未采集 → unknown。

口径要点（踩过的坑，勿改）：
    · 容量使用率 =（总容量 − 空闲容量）/ 总容量，多存储池按存储节点(host)**去重**后汇总；
    · 作业 state=idle 属**在线**，离线仅限 disabled/paused/not_scheduled/canceled/error/failed；
    · 执行历史 start_time 为时间戳入库的 UTC，统计"当天"须先按 UTC+8 取日期边界；
    · 告警级别在 error.level，文案需渲染后才可读。
"""
import datetime as _dt
import json
import os
import socket
import time
from urllib.parse import urlsplit

from django.conf import settings
from django.db.models import Sum
from django.utils import timezone

from . import platform as dp
from .models import (BackupJobRun, BackupPolicy, DbackupAlert, DbackupPlatform,
                     InspectionReport)

CN_TZ = timezone.get_fixed_timezone(8 * 60)

OK, WARN, FAIL, UNK = "ok", "warn", "fail", "unknown"

# 告警：>= WARNING 视为需要关注
BAD_LEVELS = ("WARNING", "ERROR", "CRITICAL", "EMERGENCY")
SEVERE_LEVELS = ("ERROR", "CRITICAL", "EMERGENCY")

# 策略"在线"与"离线"状态（与 platform._OFFLINE_JOB_STATES 保持一致）
ONLINE_POLICY_STATES = ("idle", "running", "completed", "ok")
OFFLINE_POLICY_STATES = ("disabled", "paused", "canceled", "not_scheduled")

# 容量使用率阈值（方案口径）
CAP_WARN, CAP_FAIL = 80.0, 90.0
# 当日作业成功率阈值
RATE_OK, RATE_WARN = 99.0, 95.0
# 策略超期未执行阈值（小时）
STALE_HOURS = 48


def _item(name, value, level=OK, standard="", detail=""):
    return {"name": name, "value": value, "level": level,
            "standard": standard, "detail": detail}


def _level(fail_cond, warn_cond):
    """归一化级别：满足 fail 条件 → fail；否则满足 warn 条件 → warn；否则 ok。"""
    return FAIL if fail_cond else (WARN if warn_cond else OK)


def _rollup(items):
    levels = [i["level"] for i in items]
    if FAIL in levels:
        return FAIL
    if WARN in levels:
        return WARN
    if levels and all(l == UNK for l in levels):
        return UNK
    return OK


LEVEL_TEXT = {OK: "正常", WARN: "关注", FAIL: "异常", UNK: "未采集"}
CATEGORY_ORDER = {"fail": 0, "warn": 1, "unknown": 2, "ok": 3}


def _fmt_dt(dt):
    return timezone.localtime(dt, CN_TZ).strftime("%Y-%m-%d %H:%M") if dt else "-"


def _today_window(now=None):
    """返回 (当日 UTC 起点, 当前时刻, 北京日期字符串)。"""
    now = now or timezone.now()
    start_cn = timezone.localtime(now, CN_TZ).replace(
        hour=0, minute=0, second=0, microsecond=0)
    return start_cn.astimezone(timezone.utc), now, start_cn.strftime("%Y-%m-%d")


def _fmt_size(num):
    num = float(num or 0)
    for unit in ("B", "KB", "MB", "GB", "TB", "PB"):
        if num < 1024 or unit == "PB":
            return ("%.1f %s" % (num, unit)) if unit != "B" else ("%d B" % num)
        num /= 1024.0


# ---------------------------------------------------------------------------
# 一、平台软件健康度
# ---------------------------------------------------------------------------

def _probe_platform(p):
    """单平台登录 + 服务端信息探测，返回探测记录。"""
    conn = {"id": p.id, "name": p.name, "base_url": p.base_url,
            "username": p.username, "password": p.get_password(),
            "verify": p.verify_ssl}
    rec = {"platform_id": p.id, "name": p.name, "login_ok": False,
           "latency_ms": None, "server_ok": False,
           "server_name": "", "server_version": "", "msg": ""}
    t0 = time.time()
    try:
        s, headers = dp.login(conn, timeout=10)
        rec["login_ok"] = True
    except Exception as exc:  # noqa: BLE001
        rec["msg"] = "登录失败：%s" % str(exc)[:160]
        rec["latency_ms"] = int((time.time() - t0) * 1000)
        return rec
    try:
        r = s.get(conn["base_url"] + "/d2/r/v2/server", headers=headers,
                  verify=conn.get("verify", False), timeout=15)
        data = r.json() or {}
        rec["latency_ms"] = int((time.time() - t0) * 1000)
        rec["server_ok"] = bool(data)
        rec["server_name"] = data.get("name") or data.get("nodename") or ""
        rec["server_version"] = (data.get("version") or data.get("build_version")
                                 or data.get("product_version") or "")
    except Exception as exc:  # noqa: BLE001
        rec["latency_ms"] = int((time.time() - t0) * 1000)
        rec["msg"] = "读取服务端信息失败：%s" % str(exc)[:140]
    return rec


def _scan_sync_log(tail=200):
    """扫描同步日志尾部，返回 (最近一行失败记录, 失败条数)。"""
    path = os.path.join(str(getattr(settings, "BASE_DIR", "")), "sync.log")
    if not os.path.isfile(path):
        return "", 0
    try:
        with open(path, "r", errors="ignore") as fh:
            lines = fh.readlines()[-tail:]
    except OSError:
        return "", 0
    fails = [ln.strip() for ln in lines
             if ("同步失败" in ln) or ("失败" in ln and "|" in ln)]
    return (fails[-1][:200] if fails else ""), len(fails)


PORT_TIMEOUT = 3.0  # 端口连通探测超时（秒）


def _probe_port(base_url):
    """对平台 base_url 的 host:port 做 TCP 连通探测。

    返回 (host, port, ok, elapsed_ms, msg)。
    """
    try:
        parts = urlsplit(base_url if "://" in base_url else "https://" + base_url)
        host = parts.hostname or ""
        port = parts.port or (443 if parts.scheme == "https" else 80)
    except ValueError:
        return "", 0, False, 0, "地址无法解析"
    if not host:
        return "", 0, False, 0, "地址缺少主机名"
    t0 = time.time()
    try:
        with socket.create_connection((host, port), timeout=PORT_TIMEOUT):
            return host, port, True, int((time.time() - t0) * 1000), ""
    except socket.timeout:
        return host, port, False, int((time.time() - t0) * 1000), "连接超时（%ds）" % int(PORT_TIMEOUT)
    except OSError as exc:
        return host, port, False, int((time.time() - t0) * 1000), str(exc)[:120] or "连接失败"


def _cat_software(now, today_start, probes):
    items = []
    enabled_count = len(probes)

    # 1 平台登录可用性
    bad = [p for p in probes if not p["login_ok"]]
    items.append(_item(
        "平台登录可用性",
        "全部正常（%d 个平台）" % enabled_count if not bad else
        "异常：%s" % "、".join(p["name"] for p in bad),
        FAIL if bad else (UNK if not enabled_count else OK),
        "全部启用平台均可正常登录",
        "；".join("%s：%s" % (p["name"], p["msg"]) for p in bad if p["msg"]) or "登录全部成功"))

    # 2 平台连接状态（库内最近检测结果 + 时效）
    stale_check = now - _dt.timedelta(hours=24)
    st_bad = []
    for p in DbackupPlatform.objects.filter(enabled=True):
        if p.status not in ("ok", "online") or not p.last_check or p.last_check < stale_check:
            st_bad.append("%s（%s）" % (p.name, p.status_msg or p.status or "未检测"))
    items.append(_item(
        "平台连接状态",
        "全部正常" if not st_bad else "异常：%s" % "；".join(st_bad)[:200],
        FAIL if st_bad else (UNK if not enabled_count else OK),
        "平台连接状态为“连接正常”且 24 小时内有检测记录",
        "最近检测结果取自平台对接配置"))

    # 3 平台服务端信息
    srv_bad = [p["name"] for p in probes if p["login_ok"] and not p["server_ok"]]
    srv_ok = [p for p in probes if p["server_ok"]]
    detail = "；".join(
        "%s %s%s" % (p["name"], p["server_name"] or "备份服务器",
                     (" v" + p["server_version"]) if p["server_version"] else "")
        for p in srv_ok) or "未采集到服务端信息"
    items.append(_item(
        "平台备份服务状态",
        "正常（%d/%d）" % (len(srv_ok), enabled_count) if not srv_bad else
        "异常：%s" % "、".join(srv_bad),
        (UNK if not enabled_count else (FAIL if srv_bad else OK)),
        "可读取到备份服务端信息（服务在运行）",
        detail))

    # 4 平台接口时延
    lats = [p["latency_ms"] for p in probes if p["latency_ms"] is not None]
    avg = round(sum(lats) / len(lats)) if lats else None
    if not lats:
        lv, val = UNK, "未采集"
    elif avg >= 5000:
        lv, val = FAIL, "%d ms（偏高）" % avg
    elif avg >= 2000:
        lv, val = WARN, "%d ms（偏慢）" % avg
    else:
        lv, val = OK, "%d ms" % avg
    items.append(_item(
        "平台接口响应时延", val, lv,
        "登录+读取服务端信息平均耗时 < 2000 ms",
        "；".join("%s %s ms" % (p["name"], p["latency_ms"]) for p in probes
                 if p["latency_ms"] is not None) or "-"))

    # 5 平台端口连通性（对接平台的 web/API 服务端口）
    port_rows = []
    port_bad = []
    for p in DbackupPlatform.objects.filter(enabled=True).order_by("id"):
        host, port, ok, ms, msg = _probe_port(p.base_url)
        port_rows.append("%s %s:%d（%d ms）" % (p.name, host or "?", port, ms))
        if not ok:
            port_bad.append("%s %s:%d %s" % (p.name, host or "?", port, msg))
    items.append(_item(
        "平台端口连通性",
        "全部可达（%s）" % "；".join(port_rows) if not port_bad else
        "不可达：%s" % "；".join(port_bad)[:200],
        (UNK if not port_rows else (FAIL if port_bad else OK)),
        "各平台服务端口均可建立 TCP 连接（超时 %d 秒）" % int(PORT_TIMEOUT),
        "；".join(port_rows) or "无启用平台"))

    # 6 同步任务日志
    line, fails = _scan_sync_log()
    items.append(_item(
        "数据同步任务日志",
        "无失败记录" if not fails else "最近存在 %d 条失败记录" % fails,
        OK if not fails else FAIL,
        "近一次数据同步无失败记录",
        line or "同步日志（sync.log）尾部无失败关键字"))
    return {"key": "software", "name": "平台软件健康度", "items": items}


# ---------------------------------------------------------------------------
# 二、硬件健康度
# ---------------------------------------------------------------------------

def _cat_hardware(platform_id=None):
    items = []

    # 1 存储容量使用率（按存储节点去重汇总）
    pools, pool_errs = dp.collect_storage_pools(platform_id)
    summary = dp.summarize_storage(pools) if pools else {}
    cap = summary.get("used_percent")
    total, free = summary.get("total_size", 0), summary.get("free_size", 0)
    if not pools:
        lv, val = UNK, "未采集到存储池"
    else:
        lv = _level(cap >= CAP_FAIL, cap >= CAP_WARN)
        val = "%s%%（已用 %s / 共 %s，%d 个节点）" % (
            cap, _fmt_size(summary.get("used_size")), _fmt_size(total),
            summary.get("node_count", 0))
    items.append(_item(
        "存储容量使用率", val, lv,
        "使用率 < 80% 正常；80%–90% 警告；≥ 90% 严重",
        "使用率 =（总容量 − 空闲容量）/ 总容量；多存储池按存储节点去重后汇总"))

    # 2 存储池状态（平台 state 取值 normal/online 为正常；storages[].online 实测恒为
    #   False，不可作为判据，故只看 pool.state）
    HEALTHY_POOL_STATES = ("normal", "online", "ok")
    off_pools = [p for p in pools
                 if (p.get("state") or "").lower() not in HEALTHY_POOL_STATES]
    items.append(_item(
        "存储池运行状态",
        "全部正常（%d 个）" % len(pools) if not off_pools else
        "异常：%s" % "、".join("%s(%s)" % (p["name"], p.get("state_text") or p.get("state"))
                              for p in off_pools)[:200],
        (UNK if not pools else (FAIL if off_pools else OK)),
        "全部存储池状态为“正常/在线”",
        "；".join(e.get("msg", "") for e in pool_errs)
        or "存储池状态取自 /d2/r/v2/storage/pools（state=normal 为正常）"))

    # 3 存储节点在线
    servers, srv_errs = dp.collect_storage_servers(platform_id)
    off_srv = [s for s in servers if not s.get("online")]
    items.append(_item(
        "存储节点在线状态",
        "全部在线（%d 个）" % len(servers) if not off_srv else
        "离线：%s" % "、".join("%s(%s)" % (s["name"], s["address"]) for s in off_srv)[:200],
        (UNK if not servers else (FAIL if off_srv else OK)),
        "全部存储服务器在线",
        "；".join(e.get("msg", "") for e in srv_errs) or "存储服务器清单取自 /d2/r/v2/server + storages"))

    # 4 磁带库与介质
    libs, medias, tape_errs = dp.collect_tape_resources(platform_id)
    if not libs and not medias:
        lv, val, detail = UNK, "未配置磁带资源", "；".join(
            e.get("msg", "") for e in tape_errs) or "本环境未使用磁带库"
    else:
        ts = dp.summarize_tape(medias, libs)
        fault = ts.get("fault_count", 0)
        lv = _level(fault > 0, ts.get("used_percent", 0) >= CAP_WARN)
        val = "磁带库 %d / 介质 %d，故障介质 %d" % (ts.get("library_count", 0),
                                                    ts.get("media_count", 0), fault)
        detail = "介质使用率 %s%%；状态分布：%s" % (
            ts.get("used_percent", 0),
            "、".join("%s %d" % (b["text"], b["count"]) for b in ts.get("by_state", [])) or "-")
    items.append(_item(
        "磁带库与介质状态", val, lv,
        "无故障介质，磁带库/驱动器可正常识别",
        detail))

    # 5 存储节点容量水位（单节点是否接近用满）
    hi = sorted((s for s in servers if (s.get("used_percent") or 0) >= CAP_WARN),
                key=lambda x: -(x.get("used_percent") or 0))
    items.append(_item(
        "存储节点容量水位",
        "无节点超过 80%%" if not hi else
        "%d 个节点超阈值：%s" % (len(hi), "、".join(
            "%s %.1f%%" % (s["name"], s.get("used_percent") or 0) for s in hi[:6])),
        (UNK if not servers else (FAIL if any((s.get("used_percent") or 0) >= CAP_FAIL
                                              for s in servers)
                                  else (WARN if hi else OK))),
        "各存储节点使用率 < 80%",
        "按存储服务器逐个核算，避免单节点打满"))

    # 6 存储服务器带外状态（用本系统登记的带外地址/账号实测）
    from .models import StorageServerOOB
    from .oob_check import check_rows
    oob_rows = list(StorageServerOOB.objects.exclude(oob_address=""))
    if not oob_rows:
        items.append(_item(
            "存储服务器带外状态", "未登记带外信息", UNK,
            "已登记带外地址的存储服务器均可达、账号有效且硬件无告警",
            "在「存储资源 → 磁盘资源」各行「登记」中填写带外地址/账号后参与巡检"))
    else:
        results = check_rows(oob_rows)
        fails = [(r, d) for r, d, st in results if st == "fail"]
        warns = [(r, d) for r, d, st in results if st == "warn"]
        if fails:
            lv = FAIL
            val = "异常 %d/%d 台：%s" % (len(fails), len(results), "、".join(
                "%s(%s)" % (r.server_name or r.oob_address, (d.get("msg") or "")[:40])
                for r, d in fails[:4]))
        elif warns:
            lv = WARN
            val = "关注 %d/%d 台：%s" % (len(warns), len(results), "、".join(
                "%s(%s)" % (r.server_name or r.oob_address, (d.get("msg") or "")[:40])
                for r, d in warns[:4]))
        else:
            lv = OK
            val = "全部正常（%d 台，带外可达且硬件健康正常）" % len(results)
        items.append(_item(
            "存储服务器带外状态", val, lv,
            "已登记带外地址全部可达、账号有效且硬件无告警",
            "用登记的带外地址/账号实测：TCP 443/80/623 可达 → Redfish 登录 → Systems/Chassis 健康状态"))
    return {"key": "hardware", "name": "硬件健康度", "items": items}


# ---------------------------------------------------------------------------
# 三、作业执行成功情况
# ---------------------------------------------------------------------------

def _cat_jobs(now, today_start, platform_id=None):
    items = []
    ok_states = sorted(dp.RUN_SUCCESS_STATES)
    fail_states = sorted(dp.RUN_FAILED_STATES)

    qs = BackupJobRun.objects.filter(start_time__gte=today_start)
    if platform_id:
        qs = qs.filter(policy__platform_id=platform_id)
    total = qs.count()
    success = qs.filter(state__in=ok_states).count()
    failed = qs.filter(state__in=fail_states).count()
    rate = round(success * 100.0 / total, 1) if total else 0.0

    # 1 当日作业总量
    items.append(_item(
        "当日执行作业数", "%d 个" % total,
        OK if total else WARN,
        "当日应有备份作业执行（全量+增量）",
        "统计区间：北京时间当日 00:00 至巡检时刻；无执行记录需确认调度是否正常"))

    # 2 当日成功率
    if not total:
        lv, val = WARN, "无执行记录"
    else:
        lv = _level(rate < RATE_WARN, rate < RATE_OK)
        val = "%s%%（成功 %d / 共 %d）" % (rate, success, total)
    items.append(_item(
        "当日作业成功率", val, lv,
        "成功率 ≥ 99% 正常；95%–99% 警告；< 95% 严重",
        "成功状态：%s" % "、".join(ok_states)))

    # 3 当日失败作业
    fail_rows = (qs.filter(state__in=fail_states)
                 .select_related("policy").order_by("-start_time")[:10])
    names = ["%s（%s）" % (r.policy.name if r.policy else "-", r.state)
             for r in fail_rows]
    items.append(_item(
        "当日失败作业", "%d 个" % failed,
        OK if failed == 0 else (FAIL if rate < RATE_WARN else WARN),
        "当日无失败作业",
        "；".join(names) or "无"))

    # 4 超期未执行策略
    stale_edge = now - _dt.timedelta(hours=STALE_HOURS)
    pol_qs = BackupPolicy.objects.filter(status__in=ONLINE_POLICY_STATES)
    if platform_id:
        pol_qs = pol_qs.filter(platform_id=platform_id)
    stale = list(pol_qs.filter(last_run__lt=stale_edge).order_by("last_run")[:10])
    items.append(_item(
        "超期未执行策略", "%d 个" % len(stale),
        OK if not stale else WARN,
        "在线策略均在 %d 小时内有执行记录" % STALE_HOURS,
        "；".join("%s（最近 %s）" % (p.name, _fmt_dt(p.last_run)) for p in stale[:6]) or "无"))

    # 5 从未执行策略
    never = list(pol_qs.filter(last_run__isnull=True)[:10])
    items.append(_item(
        "从未执行策略", "%d 个" % len(never),
        OK if not never else WARN,
        "在线策略均有执行记录",
        "；".join(p.name for p in never[:6]) or "无"))

    # 6 当日备份数据量
    size = qs.aggregate(s=Sum("backup_set_size"))["s"] or 0
    items.append(_item(
        "当日备份数据量", _fmt_size(size),
        OK if total else WARN,
        "对应当日备份集大小合计，用于趋势核对",
        "数据量为备份集大小之和；异常骤降需核查"))
    return {"key": "jobs", "name": "作业执行成功情况", "items": items}


# ---------------------------------------------------------------------------
# 四、平台告警
# ---------------------------------------------------------------------------

def _cat_alerts(now, today_start, platform_id=None):
    items = []
    aqs = DbackupAlert.objects.filter(created_on__gte=today_start)
    if platform_id:
        aqs = aqs.filter(platform_id=platform_id)

    total = aqs.count()
    by_level = {}
    for lv in aqs.values_list("level", flat=True):
        key = lv or "INFO"
        by_level[key] = by_level.get(key, 0) + 1
    severe = sum(by_level.get(l, 0) for l in SEVERE_LEVELS)
    warning = by_level.get("WARNING", 0)

    # 1 当日告警总数
    items.append(_item(
        "当日告警总数", "%d 条" % total,
        OK if total == 0 else WARN,
        "当日无告警为最佳；有告警需关注分布",
        "统计区间：北京时间当日；级别分布：" +
        ("、".join("%s %d" % (k, v) for k, v in sorted(by_level.items())) or "无")))

    # 2 严重级告警
    sev_rows = (aqs.filter(level__in=SEVERE_LEVELS).order_by("-created_on")[:5])
    items.append(_item(
        "严重级告警（ERROR 及以上）", "%d 条" % severe,
        OK if severe == 0 else FAIL,
        "无 ERROR / CRITICAL / EMERGENCY 级别告警",
        "；".join("[%s] %s" % (r.level, (r.message or "")[:60]) for r in sev_rows) or "无"))

    # 3 警告级告警
    warn_rows = aqs.filter(level="WARNING").order_by("-created_on")[:5]
    items.append(_item(
        "警告级告警（WARNING）", "%d 条" % warning,
        OK if warning == 0 else WARN,
        "无 WARNING 级别告警",
        "；".join((r.message or "")[:60] for r in warn_rows) or "无"))

    # 4 告警文案可读性
    blank = aqs.filter(message="").count()
    items.append(_item(
        "告警文案可读性",
        "全部可读" if blank == 0 else "%d 条文案缺失" % blank,
        OK if blank == 0 else WARN,
        "告警文案均已按平台语言包渲染为可读文本",
        "文案取自平台 locales/zh-CN/alert.json；缺失说明级联渲染异常"))
    return {"key": "alerts", "name": "平台告警", "items": items}


# ---------------------------------------------------------------------------
# 组装报告
# ---------------------------------------------------------------------------

def build_daily_report(platform_id=None):
    """采集四大类指标，组装一份每日巡检报告 payload（不落库）。"""
    now = timezone.now()
    today_start, _now, date_str = _today_window(now)

    probes = _probe_platforms(platform_id)
    cats = [
        _cat_software(now, today_start, probes),
        _cat_hardware(platform_id),
        _cat_jobs(now, today_start, platform_id),
        _cat_alerts(now, today_start, platform_id),
    ]

    counts = {"ok": 0, "warn": 0, "fail": 0, "unknown": 0}
    for c in cats:
        c["level"] = _rollup(c["items"])
        for it in c["items"]:
            counts[it["level"]] = counts.get(it["level"], 0) + 1
    cats.sort(key=lambda c: CATEGORY_ORDER.get(c["level"], 9))

    levels = [c["level"] for c in cats]
    if FAIL in levels:
        level = FAIL
    elif WARN in levels:
        level = WARN
    elif levels and all(l == UNK for l in levels):
        level = UNK
    else:
        level = OK

    bad_cats = [c["name"] for c in cats if c["level"] in (FAIL, WARN)]
    if level == OK:
        summary = "四大类 %d 项巡检全部正常" % sum(counts.values())
    else:
        summary = "共 %d 项异常、%d 项待关注（%s）" % (
            counts.get("fail", 0), counts.get("warn", 0), "、".join(bad_cats))

    return {
        "report_date": date_str,
        "generated_at": _fmt_dt(now),
        "level": level,
        "level_text": LEVEL_TEXT.get(level, level),
        "summary": summary,
        "counts": counts,
        "item_total": sum(counts.values()),
        "platforms": [{"id": p["platform_id"], "name": p["name"],
                       "login_ok": p["login_ok"], "latency_ms": p["latency_ms"],
                       "server_ok": p["server_ok"], "msg": p["msg"]} for p in probes],
        "categories": cats,
    }


def _probe_platforms(platform_id=None):
    qs = DbackupPlatform.objects.filter(enabled=True).order_by("id")
    if platform_id:
        qs = qs.filter(id=platform_id)
    return [_probe_platform(p) for p in qs]


def generate_and_save(source="cron", platform_id=None):
    """生成并落库当日巡检报告（同日重复生成则覆盖）。返回 (记录对象, payload)。"""
    t0 = time.time()
    data = build_daily_report(platform_id=platform_id)
    cost = round(time.time() - t0, 1)
    obj, _created = InspectionReport.objects.update_or_create(
        report_date=_dt.date.fromisoformat(data["report_date"]),
        defaults={
            "level": data["level"],
            "summary": data["summary"][:500],
            "payload": json.dumps(data, ensure_ascii=False),
            "source": source,
            "cost_seconds": cost,
            "generated_at": timezone.now(),
        })
    return obj, data


def load_payload(obj):
    """解析报告记录里的 payload JSON（容错）。"""
    try:
        return json.loads(obj.payload or "{}")
    except (TypeError, ValueError):
        return {}


# ---------------------------------------------------------------------------
# 邮件渲染（本期为手动触发；cron 默认不自动发信）
# ---------------------------------------------------------------------------

def render_report_mail(data):
    """把巡检报告渲染为 (subject, html_body)。"""
    date_str = data.get("report_date") or "-"
    level = data.get("level") or "ok"
    lv_text = data.get("level_text") or LEVEL_TEXT.get(level, level)
    subject = "【统一备份管理系统】鼎甲备份系统每日巡检报告（%s · %s）" % (date_str, lv_text)

    color = {"ok": "#0e9f6e", "warn": "#d97706", "fail": "#d9534f"}.get(level, "#5a6579")
    lv_color = {"ok": "#0e9f6e", "warn": "#d97706", "fail": "#d9534f"}
    rows = []
    for cat in data.get("categories", []):
        cat_color = lv_color.get(cat.get("level"), "#5a6579")
        rows.append(
            '<tr><td colspan="4" style="background:#f2f5fa;font-weight:700;padding:8px 10px">'
            '%s <span style="color:%s">[%s]</span></td></tr>'
            % (cat.get("name", ""), cat_color,
               LEVEL_TEXT.get(cat.get("level"), cat.get("level", ""))))
        for it in cat.get("items", []):
            it_color = lv_color.get(it.get("level"), "#5a6579")
            rows.append(
                '<tr>'
                '<td style="padding:6px 10px;border-bottom:1px solid #e6eaf2">%s</td>'
                '<td style="padding:6px 10px;border-bottom:1px solid #e6eaf2">%s</td>'
                '<td style="padding:6px 10px;border-bottom:1px solid #e6eaf2;color:#5a6579">%s</td>'
                '<td style="padding:6px 10px;border-bottom:1px solid #e6eaf2;color:%s;font-weight:600">%s</td>'
                '</tr>' % (it.get("name", ""), it.get("value", ""),
                           it.get("standard", ""), it_color,
                           LEVEL_TEXT.get(it.get("level"), it.get("level", ""))))

    html = (
        '<div style="font-family:-apple-system,Segoe UI,Microsoft YaHei,sans-serif;color:#2b3445">'
        '<h2 style="margin:0 0 6px">鼎甲备份系统每日巡检报告</h2>'
        '<p style="margin:0 0 4px;color:#5a6579">巡检日期：%s ｜ 生成时间：%s</p>'
        '<p style="margin:0 0 12px">整体结论：<b style="color:%s">%s</b> ｜ %s</p>'
        '<table style="border-collapse:collapse;width:100%%;font-size:13px">'
        '<thead><tr style="background:#1e3c72;color:#fff">'
        '<th style="padding:8px 10px;text-align:left">巡检项</th>'
        '<th style="padding:8px 10px;text-align:left">实测值</th>'
        '<th style="padding:8px 10px;text-align:left">判定标准</th>'
        '<th style="padding:8px 10px;text-align:left">结论</th></tr></thead>'
        '<tbody>%s</tbody></table>'
        '<p style="margin:14px 0 0;color:#8a94a6;font-size:12px">'
        '本邮件由统一备份管理系统自动生成。</p></div>'
    ) % (date_str, data.get("generated_at", "-"), color, lv_text,
         data.get("summary", ""), "".join(rows))
    return subject, html
