# -*- coding: utf-8 -*-
"""同步鼎甲备份平台的备份作业到 tybf 库（支持同时对接多套平台）。

用法:
    python3 sync_policies.py                  # 同步全部启用平台
    python3 sync_policies.py --platform 2     # 只同步指定平台
    python3 sync_policies.py --platform all   # 同步全部启用平台

流程: 登录平台(RSA+challenge签名) -> 获取全部备份作业 + 主机 + 存储池
      -> 按 (平台, 作业UUID) upsert 策略，并刷新执行记录与备份集。
"""
import argparse
import os
import sys
from datetime import datetime

import pymysql

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

# 初始化 Django（读取平台配置需要 ORM）
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "TYBF.settings")
import django  # noqa: E402

try:
    django.setup()
except Exception as _exc:  # pragma: no cover
    print("Django 初始化失败:", _exc)


def log(*msg):
    print(datetime.now().strftime("[%Y-%m-%d %H:%M:%S]"), " ".join(str(m) for m in msg), flush=True)


def _fit(v, n):
    """把文本截到字段上限内（留 1 位放省略号）。

    背景：底层平台一次暴露 816 个作业后，个别策略的目录串超长，
    单行 1406 错误会把整轮 7 分钟的同步整体回滚——字段一律先收敛再入库。
    """
    v = str(v if v is not None else "")
    return v if len(v) <= n else v[:n - 1] + "…"


from backup.platform import decode_fs_name, fetch_alerts, load_conns, login  # noqa: E402

MYSQL = dict(
    host=os.environ.get("DB_HOST", "127.0.0.1"),
    port=int(os.environ.get("DB_PORT", "3307")),
    user=os.environ.get("DB_USER", "tybf"),
    password=os.environ.get("DB_PASSWORD", ""),
    database=os.environ.get("DB_NAME", "tybf"),
    charset="utf8mb4",
)

# 鼎甲 weekly 的 days 取值 0-6，0=周日（实测 days=[0,1,2,3,4,5] 即周日~周五）
WEEKDAY = {0: "周日", 1: "周一", 2: "周二", 3: "周三", 4: "周四", 5: "周五", 6: "周六"}


def fetch_backup_dirs(s, H, base, minor_ids):
    """按子资源 UUID 查询备份目录（extended_attrs.entries）。

    兼容两种鼎甲版本：
      * 旧版：entries = [{"fs_name": "f:\\x\\"}, ...]（字典数组）
      * 新版：entries = ["/u01/", "/data/"]（纯字符串数组，2026-10-12 实测
        10.0.28.132 平台返回该形态，旧代码只认字典导致每条都报
        'str' object has no attribute 'get'、备份目录全部同步不上）
    """
    result = {}
    for mid in {m for m in minor_ids if m and m != "0" * 32}:
        paths = []
        try:
            r = s.get(base + "/d2/r/resources/minor",
                      params={"minor_resource_id": mid}, headers=H, timeout=20)
            data = r.json()
            rows = data.get("rows") or [] if isinstance(data, dict) else []
            for row in rows:
                if not isinstance(row, dict):
                    continue
                entries = (row.get("extended_attrs") or {}).get("entries") or []
                if not isinstance(entries, (list, tuple)):
                    continue
                for e in entries:
                    # fs_name 可能是 URL 百分号编码（如 f:\%E5%AE%A1%E8%AE%A1\ = f:\审计\）
                    if isinstance(e, dict):
                        nm = decode_fs_name(e.get("fs_name") or e.get("name"))
                    else:                       # 新版：元素本身就是路径字符串
                        nm = decode_fs_name(e)
                    if nm and nm not in paths:
                        paths.append(nm)
        except Exception as e:
            log("查询备份目录失败", mid, e)
        result[mid] = "、".join(paths) if paths else ""
    return result


def resolve_host_ip(hosts_map, host_uuid, agent=None, default_ip=""):
    """取客户端 IP 地址：主机 address -> 网卡 inet 地址 -> 别名 -> 平台本机地址。"""
    h = hosts_map.get(host_uuid)
    if h:
        ip = (h.get("address") or "").strip()
        if not ip:
            for itf in h.get("interfaces") or []:
                addr = (itf.get("address") or "").strip()
                if itf.get("family") == "inet" and addr and addr != "0.0.0.0":
                    ip = addr
                    break
        if ip:
            return ip
        return h.get("alias") or h.get("nodename") or "-"
    # 未注册主机：本地作业(backupd/catalog)归为平台本机地址
    if default_ip and "backupd" in (agent or ""):
        return default_ip
    return "-"


def fetch_pools(s, H, base):
    """获取存储池列表: uuid -> 池信息(含 retention_days)。"""
    try:
        rows = s.get(base + "/d2/r/v2/storage/pools",
                     params={"scope": "all"}, headers=H, timeout=30).json().get("rows", [])
    except Exception as e:
        log("查询存储池失败", e)
        return {}
    return {p.get("uuid"): p for p in rows if p.get("uuid")}


def fmt_retention(pool):
    """按备份目标存储池的保留策略生成保留期限文案（只写数值，不带「保留」前缀）。"""
    if not pool:
        return "-"
    attrs = pool.get("extended_attrs") or {}
    ptype = (attrs.get("policy_type") or "").lower()
    days = pool.get("retention_days") or 0
    amount = attrs.get("full_retention_amount") or 0
    if ptype == "amount" and amount:
        return "{} 个全备副本".format(amount)
    if days:
        return "{} 天".format(days)
    if amount:
        return "{} 个全备副本".format(amount)
    return "-"


def fmt_schedule(sch):
    if not sch:
        return "-"
    t = sch.get("type", "")
    start = sch.get("start", "")
    if t == "daily":
        return "每天 {} 执行".format(start[:5])
    if t == "weekly":
        # 注意：0（周日）是合法取值，不能用 if d 过滤（会把周日吞掉）
        raw = sch.get("days") or ([sch.get("day")] if sch.get("day") is not None else [])
        days = "、".join(WEEKDAY.get(d, str(d)) for d in raw if d is not None)
        return "每{} {} 执行".format(days or "周", start[:5])
    if t == "monthly":
        # 平台月度计划有两种形态（实测 314 个作业归纳）：
        # ① weeks=[N] + days=[星期]  -> 「第 N 个星期X」（占绝大多数）
        # ② 仅 days=[几号]（1~31）   -> 「每月 N 日」
        raw = sch.get("days") or ([sch.get("day")] if sch.get("day") is not None else [])
        days = [d for d in raw if d is not None]
        weeks = sch.get("weeks") or []
        if weeks:
            wtxt = "、".join("第{}个".format(w) for w in sorted(weeks))
            dtxt = "、".join(WEEKDAY.get(d, str(d)) for d in days) or "日"
            return "每月 {}{} {} 执行".format(wtxt, dtxt, start[:5])
        if days:
            return "每月 {} 日 {} 执行".format("、".join(str(d) for d in days), start[:5])
        return "每月 {} 执行".format(start[:5])
    if t == "hourly":
        return "每 {} 小时执行".format(sch.get("interval", "?"))
    return "{} {}".format(t, start[:5])


# 平台作业状态全集（与鼎甲控制台「状态」筛选一致），历史粗粒度值兼容映射
STATE_ALIAS = {
    "failed": "error",
    "cancelled": "canceled",
    "aborted": "canceled",
    "stopped": "paused",
    "starting": "running",
    "created": "running",
    "dispatching": "running",
    "pending": "running",
    "partially_completed": "completed",
    "expired": "not_scheduled",
    # 历史粗粒度值
    "ok": "idle",
}


def map_status(job):
    """作业状态直取鼎甲 state（与控制台筛选的中文一致），state 为空时按最近执行结果兜底。"""
    state = (job.get("state") or "").strip().lower()
    state = STATE_ALIAS.get(state, state)
    if state:
        return state
    result = (job.get("last_run_result") or "").strip().lower()
    if result in ("completed", "ok", "success", "finished", "done"):
        return "completed"
    if result in ("failed", "error", "aborted", "canceled", "cancelled"):
        return "error"
    return "paused"


def ts_to_dt(value):
    """unix 时间戳 -> UTC datetime。"""
    if not value:
        return None
    try:
        return datetime.utcfromtimestamp(int(value))
    except Exception:
        return None


def str_to_dt(value):
    """'YYYY-MM-DD HH:MM:SS' -> UTC datetime。"""
    if not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(str(value)[:19], fmt)
        except Exception:
            continue
    return None


def norm_subtype(v):
    """鼎甲 subtype 归一化：incremental/incr→incr，diff/differential→diff，其余→full。

    作业列表 / 执行记录 subtype、备份集 type 都走这里；增量作业鼎甲返回
    "incremental"（与 create_file_backup_job 建作业时一致），此前被兜底成
    full 导致平台把增量作业显示成完全备份。
    """
    t = (v or "full").lower()
    if t in ("incr", "incremental"):
        return "incr"
    if t in ("diff", "differential"):
        return "diff"
    return "full"


def fetch_job_runs(s, H, base, job_uuid, limit=30):
    """获取某个作业近 limit 条执行历史。"""
    try:
        rows = s.get(base + "/d2/r/v2/job/histories",
                     params={"scope": "all", "definition_uuid": job_uuid, "limit": limit},
                     headers=H, timeout=40).json().get("rows", [])
    except Exception as e:
        log("查询作业历史失败", job_uuid, e)
        return []
    rows.sort(key=lambda r: (r.get("start_time") or 0), reverse=True)
    out = []
    for r in rows[:limit]:
        summary = (r.get("extended_attrs") or {}).get("summary") or {}
        out.append((
            r.get("id") or 0,
            (r.get("state") or "").lower(),
            norm_subtype(r.get("subtype")),
            ts_to_dt(r.get("start_time")),
            ts_to_dt(r.get("end_time")),
            int(r.get("duration") or 0),
            int(r.get("source_size") or 0),
            int(r.get("backup_set_size") or 0),
            int(r.get("backup_set_storage_size") or 0),
            int(summary.get("file_count") or 0),
            r.get("pool_name") or "",
        ))
    return out


def fetch_job_sets(s, H, base, resource_uuid, job_uuid, pools):
    """获取某个作业的全部备份集。"""
    if not resource_uuid:
        return []
    try:
        rows = s.get(base + "/d2/r/v2/sets",
                     params={"scope": "all", "resource_uuid": resource_uuid,
                             "detail": "true", "storage": "true"},
                     headers=H, timeout=40).json().get("rows", [])
    except Exception as e:
        log("查询备份集失败", resource_uuid, e)
        return []
    out = []
    for r in rows:
        if job_uuid and r.get("definition_uuid") and r.get("definition_uuid") != job_uuid:
            continue
        storages = r.get("storages") or []
        storage_size = sum(int(s.get("size") or 0) for s in storages)
        pool_uuid = storages[0].get("pool_uuid") if storages else None
        pool = pools.get(pool_uuid) or {}
        out.append((
            r.get("uuid") or r.get("incarnation") or "",
            r.get("name") or "",
            norm_subtype(r.get("type")),
            str_to_dt(r.get("backup_start_time")),
            str_to_dt(r.get("backup_end_time")),
            int(r.get("source_size") or 0),
            int(r.get("size") or 0),
            storage_size,
            pool.get("name") or "",
        ))
    return out


def collect_platform(conn):
    """抓取单套平台的策略与明细。

    返回 (policies, details, jobs_count, hosts_count, pools_count)
    policies: [(name, type, source, dir, target, schedule, retention, status, last_run, job_uuid, resource_uuid, creation_time)]
    details:  [(job_uuid, resource_uuid, runs, sets)]
    """
    base = conn["base_url"]
    s, H = login(conn)

    jobs = s.get(base + "/d2/r/v2/jobs", params={"scope": "all"},
                 headers=H, timeout=30).json()["rows"]
    hosts = s.get(base + "/d2/r/v2/hosts", headers=H, timeout=30).json().get("rows", [])
    hosts_map = {}
    for h in hosts:
        key = h.get("uuid") or h.get("host_uuid")
        if key:
            hosts_map[key] = h
    server_ip = base.split("//")[-1].split(":")[0].split("/")[0]

    dirs = fetch_backup_dirs(s, H, base, [(j.get("source") or {}).get("minor_resource_id")
                                          for j in jobs])
    pools = fetch_pools(s, H, base)

    policies, details = [], []
    for j in jobs:
        if j.get("type") not in (None, "", "backup"):
            continue  # 只同步备份类作业
        src = j.get("source") or {}
        tgt = j.get("target") or {}
        job_uuid = j.get("id") or ""
        resource_uuid = src.get("id") or ""
        source = resolve_host_ip(hosts_map, j.get("host_id"), j.get("agent"), server_ip)
        backup_dir = dirs.get(src.get("minor_resource_id"), "") or "-"
        target = tgt.get("name") or tgt.get("location") or "-"
        retention = fmt_retention(pools.get(tgt.get("id")))
        subtype = norm_subtype(j.get("subtype"))
        policies.append((
            _fit(j.get("name") or "未命名作业", 95),
            subtype,
            _fit(source, 195),
            _fit(backup_dir, 1990),
            _fit(target, 195),
            _fit(fmt_schedule(j.get("schedule")), 95),
            _fit(retention, 45),
            map_status(j),
            j.get("last_run_time") or None,
            job_uuid,
            resource_uuid,
            ts_to_dt(j.get("creation_time")),
        ))
        details.append((job_uuid, resource_uuid,
                        fetch_job_runs(s, H, base, job_uuid),
                        fetch_job_sets(s, H, base, resource_uuid, job_uuid, pools)))
    return policies, details, len(jobs), len(hosts), len(pools)


def save_platform(conn, provider_id, policies, details):
    """把单套平台的抓取结果写入数据库（按 平台+作业UUID upsert）。"""
    conn_db = pymysql.connect(**MYSQL)
    try:
        with conn_db.cursor() as cur:
            if provider_id:
                cur.execute("SELECT id, job_uuid FROM backup_backuppolicy WHERE platform_id=%s",
                            (provider_id,))
            else:
                cur.execute("SELECT id, job_uuid FROM backup_backuppolicy WHERE platform_id IS NULL")
            existing = {row[1]: row[0] for row in cur.fetchall()}

            job_uuids = [p[9] for p in policies]
            added = updated = 0
            for p in policies:
                job_uuid = p[9]
                pid = existing.get(job_uuid)
                if pid:
                    cur.execute(
                        "UPDATE backup_backuppolicy SET name=%s, backup_type=%s, source=%s, "
                        "backup_dir=%s, target=%s, schedule=%s, retention=%s, status=%s, "
                        "last_run=%s, resource_uuid=%s, platform_id=%s, creation_time=%s WHERE id=%s",
                        (p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[10],
                         provider_id, p[11], pid))
                    updated += 1
                else:
                    # 注意 app_system 是「本系统登记」字段：新增时给空串占位，
                    # UPDATE 列表里永远不带它（平台没有该字段，带了会把人工登记值冲掉）
                    cur.execute(
                        "INSERT INTO backup_backuppolicy "
                        "(name, app_system, backup_type, source, backup_dir, target, schedule, "
                        " retention, status, last_run, job_uuid, resource_uuid, platform_id, "
                        " created_at, creation_time) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW(), %s)",
                        (p[0], "", p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8], p[9],
                         p[10], provider_id, p[11]))
                    added += 1

            stale = [pid for ju, pid in existing.items() if ju not in job_uuids]
            if stale:
                fmt = ",".join(["%s"] * len(stale))
                cur.execute("DELETE FROM backup_backupjobrun WHERE policy_id IN (%s)" % fmt, stale)
                cur.execute("DELETE FROM backup_backupset WHERE policy_id IN (%s)" % fmt, stale)
                cur.execute("DELETE FROM backup_backuppolicy WHERE id IN (%s)" % fmt, stale)
            log("  策略同步: 新增", added, "| 更新", updated, "| 删除", len(stale))

            if provider_id:
                cur.execute("SELECT id, job_uuid FROM backup_backuppolicy WHERE platform_id=%s",
                            (provider_id,))
            else:
                cur.execute("SELECT id, job_uuid FROM backup_backuppolicy WHERE platform_id IS NULL")
            pid_map = {row[1]: row[0] for row in cur.fetchall()}

            pids = list(pid_map.values())
            if pids:
                fmt = ",".join(["%s"] * len(pids))
                cur.execute("DELETE FROM backup_backupjobrun WHERE policy_id IN (%s)" % fmt, pids)
                cur.execute("DELETE FROM backup_backupset WHERE policy_id IN (%s)" % fmt, pids)

            run_rows, set_rows = [], []
            for job_uuid, resource_uuid, runs, sets in details:
                pid = pid_map.get(job_uuid)
                if not pid:
                    continue
                for r in runs:
                    run_rows.append((pid,) + r)
                for st in sets:
                    set_rows.append((pid,) + st)

            if run_rows:
                cur.executemany(
                    "INSERT INTO backup_backupjobrun "
                    "(policy_id, run_id, state, subtype, start_time, end_time, duration, "
                    " source_size, backup_set_size, storage_size, file_count, pool_name) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    run_rows)
            if set_rows:
                cur.executemany(
                    "INSERT INTO backup_backupset "
                    "(policy_id, set_uuid, name, backup_type, start_time, end_time, "
                    " source_size, size, storage_size, pool_name) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                    set_rows)

            conn_db.commit()
            log("  执行记录:", len(run_rows), "条 | 备份集:", len(set_rows), "个")
            return added, updated, len(stale), len(run_rows), len(set_rows)
    finally:
        conn_db.close()


def save_alerts(provider_id, alerts, window_full):
    """把单套平台的告警写入数据库（按 平台+告警UUID upsert）。

    window_full=False（平台返回的条数未达上限）说明本地已覆盖该平台全部告警，
    此时清理平台已不存在的历史记录；为 True 时只做增量 upsert，避免误删。
    返回 (新增, 更新, 清理)。
    """
    conn_db = pymysql.connect(**MYSQL)
    try:
        with conn_db.cursor() as cur:
            if provider_id:
                cur.execute("SELECT id, alert_uuid FROM backup_dbackupalert WHERE platform_id=%s",
                            (provider_id,))
            else:
                cur.execute("SELECT id, alert_uuid FROM backup_dbackupalert WHERE platform_id IS NULL")
            existing = {row[1]: row[0] for row in cur.fetchall()}

            uuids = set()
            added = updated = 0
            for a in alerts:
                au = a.get("alert_uuid") or ""
                if not au:
                    continue
                uuids.add(au)
                pid = existing.get(au)
                if pid:
                    cur.execute(
                        "UPDATE backup_dbackupalert SET alert_id=%s, created_on=%s, level=%s, "
                        "facility=%s, module=%s, message_type=%s, error_code=%s, message=%s, "
                        "source=%s, host_uuid=%s, host_name=%s, job_uuid=%s, job_name=%s, "
                        "platform_id=%s, synced_at=NOW() WHERE id=%s",
                        (a["alert_id"], a["created_on"], a["level"], a["facility"], a["module"],
                         a["message_type"], a["error_code"], a["message"], a["source"],
                         a["host_uuid"], a["host_name"], a["job_uuid"], a["job_name"],
                         provider_id, pid))
                    updated += 1
                else:
                    cur.execute(
                        "INSERT INTO backup_dbackupalert (platform_id, alert_uuid, alert_id, "
                        "created_on, level, facility, module, message_type, error_code, message, "
                        "source, host_uuid, host_name, job_uuid, job_name, synced_at) "
                        "VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, NOW())",
                        (provider_id, au, a["alert_id"], a["created_on"], a["level"],
                         a["facility"], a["module"], a["message_type"], a["error_code"],
                         a["message"], a["source"], a["host_uuid"], a["host_name"],
                         a["job_uuid"], a["job_name"]))
                    added += 1

            deleted = 0
            if not window_full:
                stale = [pid for au, pid in existing.items() if au not in uuids]
                if stale:
                    fmt = ",".join(["%s"] * len(stale))
                    cur.execute("DELETE FROM backup_dbackupalert WHERE id IN (%s)" % fmt, stale)
                    deleted = len(stale)

            conn_db.commit()
            return added, updated, deleted
    finally:
        conn_db.close()


def mark_platform_status(provider_id, ok, msg):
    """回写平台同步状态（不依赖 Django 请求上下文）。"""
    if not provider_id:
        return
    conn_db = pymysql.connect(**MYSQL)
    try:
        with conn_db.cursor() as cur:
            cur.execute(
                "UPDATE backup_dbackupplatform SET status=%s, status_msg=%s, last_sync=NOW() "
                "WHERE id=%s", ('ok' if ok else 'fail', (msg or '')[:300], provider_id))
        conn_db.commit()
    except Exception as exc:  # pragma: no cover
        log("  回写平台状态失败:", exc)
    finally:
        conn_db.close()


def main():
    parser = argparse.ArgumentParser(description="同步鼎甲备份平台数据")
    parser.add_argument("--platform", default="all",
                        help="平台 ID，或 all 表示全部启用平台")
    args = parser.parse_args()

    if args.platform == "all":
        conns = load_conns()
    else:
        conns = load_conns(int(args.platform))
    if not conns:
        log("没有可同步的平台（请检查系统设置中的平台配置）")
        return

    log("待同步平台:", "、".join(c["name"] for c in conns))
    for conn_cfg in conns:
        log("== 平台:", conn_cfg["name"], conn_cfg["base_url"])
        try:
            policies, details, n_jobs, n_hosts, n_pools = collect_platform(conn_cfg)
            log("  作业:", n_jobs, "| 主机:", n_hosts, "| 存储池:", n_pools)
            save_platform(conn_cfg, conn_cfg.get("id"), policies, details)
            # 告警同步：单独 try，告警接口异常不影响策略同步结果
            try:
                alert_items, window_full = fetch_alerts(conn_cfg)
                a_add, a_upd, a_del = save_alerts(conn_cfg.get("id"), alert_items, window_full)
                log("  告警同步: 新增", a_add, "| 更新", a_upd, "| 清理", a_del,
                    "| 本轮抓取", len(alert_items), "条")
            except Exception as exc:  # noqa: BLE001
                log("  告警同步失败:", exc)
            mark_platform_status(conn_cfg.get("id"), True,
                                 "同步成功：作业 %d 个" % len(policies))
        except Exception as exc:  # noqa: BLE001 - 单平台失败不影响其它平台
            log("  同步失败:", exc)
            mark_platform_status(conn_cfg.get("id"), False, str(exc)[:200])

    conn_db = pymysql.connect(**MYSQL)
    try:
        with conn_db.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM backup_backuppolicy")
            log("库中策略总数:", cur.fetchone()[0], "条")
            cur.execute("SELECT COUNT(*) FROM backup_dbackupalert")
            log("库中告警总数:", cur.fetchone()[0], "条")
    finally:
        conn_db.close()


if __name__ == "__main__":
    # 互斥锁：底层平台作业多时一轮同步要 6~7 分钟，cron（每 10 分钟）+ 页面手动
    # 触发容易并发，两个写阶段撞在一起会重复插入/互相回滚。抢不到锁的直接跳过。
    import fcntl
    import sys

    _lock = open("/tmp/tybf-sync.lock", "w")
    try:
        fcntl.flock(_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        log("已有同步在执行，本轮跳过（互斥锁 /tmp/tybf-sync.lock）")
        sys.exit(0)
    main()
