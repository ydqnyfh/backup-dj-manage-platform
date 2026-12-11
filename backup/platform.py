# -*- coding: utf-8 -*-
"""鼎甲 dbackup3 平台对接（支持同时对接多套平台）。

平台配置存储在 `backup.DbackupPlatform`（密码加密），本模块负责：
  * 按配置登录平台（RSA 加密密码 + challenge 签名）
  * 读取存储资源池（容量/状态/保留策略）
  * 读取备份集文件清单：优先平台 `sets/select` 的 `fs_list` 视图，
    不可用时回退解析存储端 `*.cat` 目录索引（MTF 格式）
未配置任何平台时回退到内置默认配置，保证旧功能可用。
"""
import base64
import glob
import hashlib
import json
import os
import re
import time
import urllib.parse
import urllib3
from datetime import datetime

import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding

urllib3.disable_warnings()

DEFAULT_BASE = os.environ.get("DBK_BASE", "https://10.0.28.132")
DEFAULT_USER = os.environ.get("DBK_USER", "admin")
DEFAULT_PASSWORD = os.environ.get("DBK_PASSWORD", "")

# 存储服务（dbackup3-storaged）本地数据根目录，
# 对应 HTTP 存储接口 /d2/data 映射的磁盘路径
STORAGED_DATA_ROOT = os.environ.get(
    "DBK_STORAGED_DATA_ROOT", "/var/lib/dbackup3/storaged/data")

# MTF 目录块标记
_CAT_MARKERS = ("TAPE", "SSET", "VOLB", "DIRB", "FILE", "FEND", "META", "DATA")
_MARKER_RE = re.compile(rb"VOLB|DIRB|FILE|FEND|META")
_RUN_RE = re.compile(rb"[\x20-\x7e\xc2-\xf4][\x20-\x7e\xc2-\xf4\x80-\xbf]{1,}")


def log(*msg):
    print(datetime.now().strftime("[%Y-%m-%d %H:%M:%S]"), "[dbackup]",
          " ".join(str(m) for m in msg), flush=True)


# --------------------------------------------------------------------------
# 平台连接配置
# --------------------------------------------------------------------------
def normalize_base_url(url):
    """归一化平台接口地址，容忍常见手误：

    - 去首尾空白、去结尾 ``/``
    - 缺协议时自动补 ``https://``（``10.84.208.150`` -> ``https://10.84.208.150``）
    - 协议后缺 ``//`` 时补上（``https:10.84.208.150`` -> ``https://10.84.208.150``，
      这是实测最常见的坑：requests 会报 ``Invalid URL ... No host supplied``）
    """
    u = (url or "").strip().rstrip("/")
    if not u:
        return u
    m = re.match(r"^(https?):[/\\]*(.+)$", u, re.I)
    if m:
        u = m.group(1).lower() + "://" + m.group(2)
    elif not re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", u):
        u = "https://" + u
    return u.rstrip("/")


def make_conn(base_url, username, password, verify=False, pk=None, name="", is_default=False):
    """构造连接描述。base_url 允许带结尾斜杠/带路径/缺协议，统一在此归一化。"""
    return {
        "id": pk,
        "name": name or base_url,
        "base_url": normalize_base_url(base_url),
        "username": username or "",
        "password": password or "",
        "verify": bool(verify),
        "is_default": bool(is_default),
    }


def default_conn():
    """内置默认平台（未在系统中配置任何平台时使用）。"""
    return make_conn(DEFAULT_BASE, DEFAULT_USER, DEFAULT_PASSWORD,
                     name="内置默认平台", pk=None, is_default=True)


def load_conns(platform_id=None, only_enabled=True):
    """读取平台连接配置列表。

    platform_id 为空时取全部启用平台（无配置则回退内置默认）。
    """
    try:
        from backup.models import DbackupPlatform
    except Exception as exc:  # pragma: no cover - 脱离 Django 环境时
        log("读取平台配置失败，使用内置默认:", exc)
        return [default_conn()]

    qs = DbackupPlatform.objects.all()
    if platform_id:
        qs = qs.filter(pk=platform_id)
    elif only_enabled:
        qs = qs.filter(enabled=True)

    conns = []
    for p in qs.order_by("-is_default", "id"):
        try:
            pwd = p.get_password()
        except Exception as exc:  # pragma: no cover
            log("解密平台密码失败:", p.name, exc)
            pwd = ""
        conns.append(make_conn(p.base_url, p.username, pwd, p.verify_ssl,
                               p.pk, p.name, p.is_default))
    if not conns and not platform_id:
        conns.append(default_conn())
    return conns


# --------------------------------------------------------------------------
# 平台登录
# --------------------------------------------------------------------------
def login(conn, timeout=15):
    """登录平台，返回 (requests.Session, headers)。"""
    base = conn["base_url"]
    if not base:
        raise RuntimeError("平台接口地址为空")
    s = requests.Session()
    s.verify = conn.get("verify", False)
    pk = s.get(base + "/d2/r/v2/server/public_key", timeout=timeout).json()
    pem = pk.strip().encode() if "BEGIN" in pk else (
        "-----BEGIN PUBLIC KEY-----\n" + pk + "\n-----END PUBLIC KEY-----").encode()
    pub = serialization.load_pem_public_key(pem)
    ch = s.get(base + "/d2/r/v2/host/challenge", timeout=timeout).json()["challenge"]
    pwd = conn.get("password") or ""
    enc = base64.b64encode(pub.encrypt(pwd.encode(), padding.PKCS1v15())).decode()
    sig = hashlib.sha256((ch + pwd).encode()).hexdigest() + ch
    r = s.post(base + "/d2/r/v2/user/logon",
               json={"username": conn.get("username") or "", "password": enc,
                     "remember": True, "signature": sig}, timeout=timeout)
    if "dbackup3.session" not in s.cookies:
        raise RuntimeError("平台登录失败: " + r.text[:200])
    return s, {"X-CSRF-Token": r.headers.get("X-CSRF-Token", "")}


def dbackup_login(conn=None):
    """兼容旧调用：不传配置时使用默认平台。"""
    return login(conn or (load_conns() or [default_conn()])[0])


def test_connection(conn):
    """测试平台连通性与账号有效性，返回 (ok, message, job_count)。"""
    try:
        s, h = login(conn)
    except Exception as exc:  # noqa: BLE001
        return False, "登录失败：%s" % exc, 0
    try:
        r = s.get(conn["base_url"] + "/d2/r/v2/jobs",
                  params={"scope": "all"}, headers=h, timeout=30)
        jobs = r.json().get("rows", [])
        return True, "连接成功，读取到 %d 个备份作业" % len(jobs), len(jobs)
    except Exception as exc:  # noqa: BLE001
        return True, "登录成功，但读取作业失败：%s" % exc, 0


# --------------------------------------------------------------------------
# 平台侧数据
# --------------------------------------------------------------------------
def fetch_set_info(session, headers, base, resource_uuid, set_uuid):
    """查询备份集在平台侧的定位信息（uri / seq / minor_resource_id / 存储池）。"""
    r = session.get(base + "/d2/r/v2/sets",
                    params={"scope": "all", "resource_uuid": resource_uuid,
                            "detail": "true", "storage": "true"},
                    headers=headers, timeout=40)
    for row in r.json().get("rows", []):
        if row.get("uuid") != set_uuid:
            continue
        pool_uuid = ""
        for st in row.get("storages") or []:
            if st.get("pool_uuid"):
                pool_uuid = st["pool_uuid"]
                break
        return {
            "uri": row.get("uri") or "",
            "seq": row.get("seq") or 1,
            "minor_resource_id": row.get("minor_resource_id") or "",
            "pool_uuid": pool_uuid,
            "agent": row.get("agent") or "",
            "name": row.get("name") or "",
            "start_time": row.get("backup_start_time") or "",
            "type": row.get("type") or "",
            "size": row.get("size") or 0,
            "source_size": row.get("source_size") or 0,
        }
    return None


def fetch_pool_location(session, headers, base, pool_uuid):
    """取存储池的访问地址（用于判断是否为本地磁盘存储）。"""
    try:
        r = session.get(base + "/d2/r/v2/storage/pools",
                        params={"scope": "all"}, headers=headers, timeout=30)
        for p in r.json().get("rows", []):
            if p.get("uuid") == pool_uuid:
                return p.get("location") or ""
    except Exception as exc:  # pragma: no cover - 容错
        log("查询存储池失败:", exc)
    return ""


def platform_module(agent):
    """由平台 agent 标识推导浏览模块名，如 backup.file.windows-x86 -> file。"""
    parts = (agent or "").split(".")
    if len(parts) >= 2 and parts[1]:
        if parts[1] == "os" and len(parts) > 2 and parts[2] == "windows-x86":
            return "winos"
        return parts[1]
    return "file"


def decode_fs_name(value):
    """平台部分接口返回的文件/目录名是 URL 百分号编码（如 fs_name=f:\\%E5%AE%A1%E8%AE%A1\\
    实际是 f:\\审计\\），按 UTF-8 解码；非法 % 序列原样保留，不影响正常路径。"""
    if not value:
        return value
    try:
        return urllib.parse.unquote(str(value))
    except Exception:  # noqa: BLE001 - 解码失败退回原值
        return value


def try_platform_fs_list(session, headers, base, set_info, module):
    """调用平台备份集文件浏览接口；不可用时返回 None。"""
    body = {
        "module": module,
        "view": "fs_list",
        "uuid": set_info.get("_set_uuid", ""),
        "pool_uuid": set_info.get("pool_uuid", ""),
        "path": "",
        "is_fs_name": False,
        "code_page": "utf-8",
    }
    try:
        r = session.post(base + "/d2/r/v2/sets/select", json=body,
                         headers=headers, timeout=60)
        if r.status_code != 200:
            log("平台文件浏览接口不可用:", r.status_code, r.text[:160])
            return None
        data = r.json()
        rows = data.get("result") if isinstance(data, dict) else None
        rows = rows if isinstance(rows, list) else (data if isinstance(data, list) else None)
        if rows is None:
            log("平台文件浏览接口返回异常结构:", str(data)[:160])
            return None
        files = []
        for it in rows:
            name = decode_fs_name(it.get("fs_name") or it.get("name")
                                  or it.get("file") or "")
            if not name:
                continue
            files.append({
                "name": name,
                "dir": bool(it.get("dir")),
                "size": it.get("size") or 0,
                "mtime": it.get("mtime") or "",
                "path": decode_fs_name(it.get("path") or name),
            })
        return files
    except Exception as exc:
        log("平台文件浏览接口异常:", exc)
        return None


# --------------------------------------------------------------------------
# 存储资源池
# --------------------------------------------------------------------------
_STATE_TEXT = {
    "normal": "正常",
    "online": "在线",
    "offline": "离线",
    "error": "异常",
    "abnormal": "异常",
    "full": "已满",
    "readonly": "只读",
    "read_only": "只读",
    "rebuilding": "重建中",
    "deleting": "删除中",
    "unknown": "未知",
}

_POLICY_TYPE_TEXT = {
    "time": "按时间",
    "amount": "按副本数",
    "": "未启用",
}

# 平台作业（策略）状态中文，取自鼎甲控制台 zh-CN 语言包 translation.json
# （job.state_* / state.* 键，2026-10-09 提取）
JOB_STATE_TEXT = {
    "created": "已创建",
    "dispatching": "调度中",
    "starting": "启动中",
    "running": "运行中",
    "completed": "已完成",
    "idle": "空闲",
    "paused": "已暂停",
    "disabled": "已禁用",
    "not_scheduled": "未正常调度",
    "canceled": "已取消",
    "error": "错误",
    "failed": "失败",
    "pending": "挂起",
    "partially_completed": "部分成功",
    "expired": "已过期",
}

# 视为「离线（已停用/不再调度）」的作业状态，其余状态算作在线
_OFFLINE_JOB_STATES = {
    "disabled", "paused", "not_scheduled", "canceled", "cancelled",
    "aborted", "error", "failed", "deleted", "nonexistent", "stopped", "offline",
}

# 任务执行成功 / 失败的状态值
RUN_SUCCESS_STATES = {"completed", "success", "ok", "finished", "done"}
RUN_FAILED_STATES = {"failed", "error", "aborted", "canceled", "cancelled", "timeout"}


def job_online(state):
    """作业（策略）是否在线：未停用/未暂停即视为在线。"""
    return (state or "").strip().lower() not in _OFFLINE_JOB_STATES


def job_abnormal(job):
    """作业（策略）是否未正常调度：直接取鼎甲作业状态字段。

    与鼎甲控制台「状态」筛选一致：已禁用 / 已暂停 / 已取消 /
    未正常调度 / 错误 等非正常调度状态即计入；
    不再用「最近一次执行结果」推断（避免空闲但上次失败的作业被误计入）。
    """
    return not job_online((job.get("state") or "").strip().lower())


def _pool_retention(pool):
    """按存储池的保留策略生成文案。"""
    attrs = pool.get("extended_attrs") or {}
    ptype = (attrs.get("policy_type") or "").lower()
    days = pool.get("retention_days") or 0
    amount = attrs.get("full_retention_amount") or 0
    if ptype == "amount" and amount:
        text = "%s 个全备副本" % amount
    elif days:
        text = "%s 天" % days
    else:
        text = "不启用时间保留"
    return {
        "retention": text,
        "retention_days": days,
        "policy_type": ptype,
        "policy_type_text": _POLICY_TYPE_TEXT.get(ptype, ptype or "未启用"),
        "retention_amount": amount,
    }


def get_pools(session, headers, base):
    """读平台存储池原始行。"""
    r = session.get(base + "/d2/r/v2/storage/pools",
                    params={"scope": "all"}, headers=headers, timeout=40)
    r.raise_for_status()
    return r.json().get("rows", [])


def get_jobs(session, headers, base):
    """读平台作业原始行（只保留备份类作业）。"""
    r = session.get(base + "/d2/r/v2/jobs",
                    params={"scope": "all"}, headers=headers, timeout=40)
    r.raise_for_status()
    return [j for j in r.json().get("rows", [])
            if j.get("type") in (None, "", "backup")]


def parse_storage_pools(rows, conn):
    """把平台返回的存储池原始行解析为结构化清单。"""
    pools = []
    for p in rows:
        attrs = p.get("extended_attrs") or {}
        storages = p.get("storages") or []
        st = storages[0] if storages else {}
        st_attrs = st.get("extended_attrs") or {}
        total = int(st_attrs.get("size") or 0)
        free = int(st_attrs.get("free_size") or 0)
        # 注意：storage.used_bytes 实为备份目录(catalog)元数据大小，并非磁盘占用；
        # 磁盘已用量用 总容量 - 空闲容量 计算，catalog 大小单独保留。
        catalog = int(st_attrs.get("catalog_size") or st.get("used_bytes") or 0)
        used = max(total - free, 0) if (total and free) else 0
        percent = round(used * 100.0 / total, 1) if total else 0.0
        state = (p.get("state") or "").lower()

        info = {
            "uuid": p.get("uuid") or "",
            "name": p.get("name") or p.get("uuid") or "",
            "platform_id": conn.get("id"),
            "platform_name": conn.get("name") or "",
            "base_url": conn.get("base_url") or "",
            "device_type": st.get("type") or p.get("device_type") or "",
            "impl": p.get("impl") or p.get("type") or "",
            "state": state,
            "state_text": _STATE_TEXT.get(state, state or "-"),
            "online": bool(st.get("online", True)),
            "immutable": bool(attrs.get("immutable")),
            "delay_deleting": bool(attrs.get("delay_deleting")),
            "high_water_mark": p.get("high_water_mark") or 0,
            "host": st.get("host") or "",
            "host_uuid": st.get("host_uuid") or attrs.get("host_uuid") or "",
            "path": st.get("path") or "",
            "url": st.get("url") or "",
            "storage_node_count": len(storages),
            "total_size": total,
            "free_size": free,
            "used_size": used,
            "catalog_size": catalog,
            "used_percent": percent,
            "backup_set_size": int(p.get("backup_set_size") or 0),
            "backup_set_storage_size": int(p.get("backup_set_storage_size") or 0),
            "backup_storage_size": int(p.get("backup_storage_size") or 0),
            "creation_time": ts_to_iso(p.get("creation_time")),
            "owner": p.get("user_name") or "",
        }
        info.update(_pool_retention(p))
        pools.append(info)
    return pools


def fetch_storage_pools(conn):
    """从指定平台获取存储资源池清单（含容量、状态、保留策略）。"""
    session, headers = login(conn)
    return parse_storage_pools(get_pools(session, headers, conn["base_url"]), conn)


def collect_storage_pools(platform_id=None):
    """汇总多套平台的存储资源池。

    返回 (pools, errors)：单套平台失败不影响其它平台。
    """
    pools, errors = [], []
    for conn in load_conns(platform_id):
        try:
            pools.extend(fetch_storage_pools(conn))
        except Exception as exc:  # noqa: BLE001
            log("获取存储池失败:", conn.get("name"), exc)
            errors.append({"platform_id": conn.get("id"),
                           "platform_name": conn.get("name"),
                           "msg": str(exc)[:200]})
    return pools, errors


def collect_storage_servers(platform_id=None):
    """汇总多套平台的存储服务器（对应鼎甲控制台 存储→存储服务器 页）。

    数据源：
      /d2/r/v2/server    —— 本机备份服务器（仅一台，名称可信）
      /d2/r/v2/storages  —— 存储条目，按 host_uuid 分组即各存储服务器
      /d2/r/v2/hosts     —— 主机索引（一次拉全），按 uuid 取名称/地址/在线状态
    返回 (servers, errors)。
    """
    servers, errors = [], []
    for conn in load_conns(platform_id):
        try:
            s, headers = login(conn)
            base = conn["base_url"]
            srv = s.get(base + "/d2/r/v2/server", headers=headers,
                        verify=conn.get("verify", False), timeout=15).json()
            rows = s.get(base + "/d2/r/v2/storages", headers=headers,
                         verify=conn.get("verify", False), timeout=30).json().get("rows") or []
            host_rows = s.get(base + "/d2/r/v2/hosts", headers=headers,
                              verify=conn.get("verify", False), timeout=30).json().get("rows") or []
            host_idx = {h.get("uuid"): h for h in host_rows if h.get("uuid")}

            # 本机服务器信息（/d2/r/v2/server 只描述备份服务器自身）
            local_uuid = srv.get("uuid") or ""
            local_name = srv.get("name") or "-"

            # storages 按 host_uuid 分组，即得各存储服务器及其存储条目
            groups = {}
            for r in rows:
                groups.setdefault(r.get("host_uuid") or "", []).append(r)
            # 本机即使没有存储条目也要出现
            if local_uuid and local_uuid not in groups:
                groups[local_uuid] = []

            for hu, items in groups.items():
                h = host_idx.get(hu) or {}
                # 容量口径：只统计磁盘条目（同一存储区多个条目共享物理空间，
                # 取 size 最大 / free 最小）。磁带库（tape）容量与磁盘无关且巨大，
                # 混入会把使用率撑到 98%+ 的假象，故不计入「空间」；条目计数仍含全部。
                disk_items = [r for r in items
                              if (r.get("type") or "").lower() != "tape"] or items
                sizes = [int((r.get("extended_attrs") or {}).get("size") or 0) for r in disk_items]
                frees = [int((r.get("extended_attrs") or {}).get("free_size") or 0) for r in disk_items]
                total = max(sizes) if sizes else 0
                free = min(frees) if frees else 0
                # 同一存储区上的多个存储条目共享同一物理空间，容量取 size 最大/free 最小
                used = max(total - free, 0) if total else 0
                percent = round(used * 100.0 / total, 1) if total else 0.0
                st0 = items[0] if items else {}
                addr = (h.get("address") or h.get("preferred_source_address")
                        or st0.get("host") or "-")
                # 名称：本机用 server.name；其余取主机 nodename/sysname/alias，兜底用地址
                name = local_name if hu == local_uuid else (
                    h.get("nodename") or h.get("sysname") or h.get("alias")
                    or (addr if addr != "-" else hu[:8]))
                online = bool(h.get("online", True)) if h else True
                if hu == local_uuid:
                    online = True   # 本机备份服务器：API 能应答即在线
                servers.append({
                    "uuid": hu or (st0.get("host_uuid") or ""),
                    "name": name or "-",
                    "address": addr,
                    "network": "Net(%s:%s)" % (st0.get("host"), st0.get("port"))
                               if st0.get("host") else "",
                    "online": online,
                    "total_size": total,
                    "free_size": free,
                    "used_size": used,
                    "used_percent": percent,
                    "storage_count": len(items),
                    "local": hu == local_uuid,
                    "platform_id": conn.get("id"),
                    "platform_name": conn.get("name") or "",
                })
            servers.sort(key=lambda x: (not x.get("local"), str(x.get("address"))))
        except Exception as exc:  # noqa: BLE001
            log("获取存储服务器失败:", conn.get("name"), exc)
            errors.append({"platform_id": conn.get("id"),
                           "platform_name": conn.get("name"),
                           "msg": str(exc)[:200]})
    return servers, errors


# --------------------------------------------------------------------------
# 磁带资源（磁带库 / 介质）—— 对应鼎甲控制台 存储→磁带库 / 介质
# --------------------------------------------------------------------------
# 接口（自控制台 SPA 反查得到，均在 /d2/r/v2/tapemgr/ 下）：
#   libraries     磁带库     —— 裸数组，非 {rows}
#   changers      换带机（机械臂）
#   drives        驱动器
#   medias        介质（磁带）—— {rows, total}
#   media_groups  介质组
TAPE_API = {
    "libraries": "/d2/r/v2/tapemgr/libraries",
    "changers": "/d2/r/v2/tapemgr/changers",
    "drives": "/d2/r/v2/tapemgr/drives",
    "medias": "/d2/r/v2/tapemgr/medias",
    "media_groups": "/d2/r/v2/tapemgr/media_groups",
}

# 介质状态中文映射（medias[].state）
# 取值来自平台图标资源 images/tape/<state>.png 与控制台 TapeMediaColumns 分片
TAPE_MEDIA_STATE_LABEL = {
    "blank": "空白",
    "empty": "空白",
    "current": "使用中",
    "full": "已写满",
    "expired": "已过期",
    "retrieved": "已取回",
    "retired": "已退役",
    "offline": "离线",
    "online": "在库",
    "clean": "清洗带",
    "cleaning": "清洗中",
    "error": "故障",
    "bad": "损坏",
    "fault": "故障",
    "readonly": "只读",
    "unavailable": "不可用",
    "spare": "备用",
}
# 介质状态排序权重（待关注/在用靠前，离线靠后）
TAPE_MEDIA_STATE_ORDER = ["error", "bad", "fault", "full", "current", "expired",
                          "clean", "cleaning", "blank", "empty", "spare",
                          "retrieved", "retired", "online", "offline",
                          "unavailable", "readonly"]
# 清洗带不算业务数据介质，容量/已用一律按「-」处理
TAPE_CLEAN_TYPES = ("cleaning", "clean")

TAPE_MEDIA_LIMIT = 5000     # 单平台介质抓取上限（实测 381 条，留足余量）


def _tape_state_text(state):
    st = (state or "").strip()
    return TAPE_MEDIA_STATE_LABEL.get(st.lower(), st or "-")


def _tape_get(session, headers, base, verify, key, params=None, timeout=60):
    """取 tapemgr 某类资源，返回 list（兼容裸数组 / {rows} 两种形态）。"""
    r = session.get(base + TAPE_API[key], params=params or {"scope": "all"},
                    headers=headers, verify=verify, timeout=timeout)
    try:
        j = r.json()
    except Exception:  # noqa: BLE001
        return []
    if isinstance(j, list):
        return j
    if isinstance(j, dict):
        return j.get("rows") or []
    return []


def parse_tape_libraries(rows, conn=None):
    """磁带库行归一化（用于页面顶部的磁带库概览）。"""
    conn = conn or {}
    out = []
    for lb in rows or []:
        changer = (lb.get("changer_info") or [{}])[0] or {}
        ext = lb.get("extended_attrs") or {}
        media_info = lb.get("media_info") or []
        data_medias = sum(int(mi.get("medias") or 0) for mi in media_info
                          if (mi.get("type") or "") != "clean")
        out.append({
            "id": lb.get("id"),
            "name": lb.get("name") or "-",
            "type": lb.get("type") or "",
            "status": lb.get("status") or "",
            "vendor": changer.get("vendor") or "",
            "model": changer.get("model") or "",
            "serial_number": changer.get("serial_number") or "",
            "revision": changer.get("revision") or "",
            "slots": int(lb.get("slots") or 0),
            "ie_slots": int(lb.get("ie_slots") or 0),
            "drives": int(lb.get("drives") or 0),
            "configured_drives": int(lb.get("configured_drives") or 0),
            "default_media_type": ext.get("default_media_type") or "",
            "default_media_capacity": int(ext.get("default_media_capacity") or 0),
            "media_total": sum(int(mi.get("medias") or 0) for mi in media_info),
            "media_data": data_medias,
            "media_offline": sum(int(mi.get("offline") or 0) for mi in media_info),
            "attached_hosts": lb.get("attached_hosts") or [],
            "error": ext.get("error") or "",
            "platform_id": conn.get("id"),
            "platform_name": conn.get("name") or "",
        })
    return out


def parse_tape_medias(rows, conn=None):
    """介质（磁带）行归一化。

    容量口径与控制台 `TapeMediaColumns` 保持一致：
      使用率 = native_used / capacity（超过 1 按 100% 计，已写满直接记 100%）
      已用   = native_used（已写满或超出时按 capacity 计）
    平台 raw 的 `used` 是写入的数据量（含压缩，可能大于介质容量），
    单独放在 `written` 字段备查，不用作使用率分子。
    """
    conn = conn or {}
    out = []
    for m in rows or []:
        capacity = int(m.get("capacity") or 0)
        native_used = int(m.get("native_used") or 0)
        state = (m.get("state") or "").lower()
        is_clean = (m.get("media_type") or "").lower() in TAPE_CLEAN_TYPES
        if is_clean:
            capacity = 0
            native_used = 0
            used = 0
            percent = 0.0
        else:
            ratio = (float(native_used) / capacity) if capacity else 0.0
            used = capacity if (ratio > 1 or state == "full") else native_used
            if state == "full":
                ratio = 1.0
            percent = round(min(ratio, 1.0) * 100, 1)
        drive = m.get("drive")
        drive_txt = ""
        if isinstance(drive, dict):
            drive_txt = drive.get("serial_number") or str(drive.get("drive_number") or "")
        elif drive not in (None, ""):
            drive_txt = str(drive)
        out.append({
            "uid": "%s:%s" % (conn.get("id") or 0, m.get("id")),
            "id": m.get("id"),
            "media_tag": m.get("media_tag") or "",
            "label": m.get("label") or "",
            "media_type": "清洗带" if is_clean else (m.get("media_type") or ""),
            "state": m.get("state") or "",
            "state_text": _tape_state_text(m.get("state")),
            "library": m.get("tape_library_name") or "",
            "group": m.get("media_group_name") or "",
            "slot": m.get("slot"),
            "porter": int(m.get("porter") or 0),
            "capacity": capacity,
            "used": used,
            "written": int(m.get("used") or 0),
            "native_used": native_used,
            "used_percent": percent,
            "files": int(m.get("files") or 0),
            "full": bool(m.get("full")) or state == "full",
            "media_fault": bool(m.get("media_fault")),
            "cleaning": is_clean,
            "drive": drive_txt,
            "manufacturer": m.get("manufacturer") or "",
            "media_serial_number": m.get("media_serial_number") or "",
            "manufacture_date": m.get("manufacture_date") or "",
            "last_write_time": ts_to_iso(m.get("last_write_time")),
            "last_write_ts": int(m.get("last_write_time") or 0),
            "attrs_flags": m.get("attrs_flags") or [],
            "platform_id": conn.get("id"),
            "platform_name": conn.get("name") or "",
        })
    out.sort(key=lambda x: (
        x.get("library") or "", x.get("group") or "",
        TAPE_MEDIA_STATE_ORDER.index(x["state"].lower())
        if x["state"].lower() in TAPE_MEDIA_STATE_ORDER else 99,
        x.get("media_tag") or ""))
    return out


def fetch_tape_medias(conn):
    """从指定平台获取磁带介质清单。"""
    session, headers = login(conn)
    base = conn["base_url"]
    rows = _tape_get(session, headers, base, conn.get("verify", False), "medias",
                     {"scope": "all", "limit": TAPE_MEDIA_LIMIT})
    return parse_tape_medias(rows, conn)


def fetch_tape_libraries(conn):
    """从指定平台获取磁带库清单。"""
    session, headers = login(conn)
    base = conn["base_url"]
    rows = _tape_get(session, headers, base, conn.get("verify", False), "libraries")
    return parse_tape_libraries(rows, conn)


def collect_tape_medias(platform_id=None):
    """汇总多套平台的磁带介质清单，返回 (medias, errors)。"""
    medias, errors = [], []
    for conn in load_conns(platform_id):
        try:
            medias.extend(fetch_tape_medias(conn))
        except Exception as exc:  # noqa: BLE001
            log("获取磁带介质失败:", conn.get("name"), exc)
            errors.append({"platform_id": conn.get("id"),
                           "platform_name": conn.get("name"),
                           "msg": str(exc)[:200]})
    return medias, errors


def collect_tape_libraries(platform_id=None):
    """汇总多套平台的磁带库清单，返回 (libraries, errors)。"""
    libs, errors = [], []
    for conn in load_conns(platform_id):
        try:
            libs.extend(fetch_tape_libraries(conn))
        except Exception as exc:  # noqa: BLE001
            log("获取磁带库失败:", conn.get("name"), exc)
            errors.append({"platform_id": conn.get("id"),
                           "platform_name": conn.get("name"),
                           "msg": str(exc)[:200]})
    return libs, errors


def collect_tape_resources(platform_id=None):
    """一次登录同时取磁带库 + 介质（页面用），返回 (libraries, medias, errors)。"""
    libs, medias, errors = [], [], []
    for conn in load_conns(platform_id):
        try:
            session, headers = login(conn)
            base = conn["base_url"]
            verify = conn.get("verify", False)
            libs.extend(parse_tape_libraries(
                _tape_get(session, headers, base, verify, "libraries"), conn))
            medias.extend(parse_tape_medias(
                _tape_get(session, headers, base, verify, "medias",
                          {"scope": "all", "limit": TAPE_MEDIA_LIMIT}), conn))
        except Exception as exc:  # noqa: BLE001
            log("获取磁带资源失败:", conn.get("name"), exc)
            errors.append({"platform_id": conn.get("id"),
                           "platform_name": conn.get("name"),
                           "msg": str(exc)[:200]})
    return libs, medias, errors


def summarize_tape(medias, libraries=None):
    """磁带资源汇总：介质数 / 容量 / 使用率 / 状态分布。"""
    total = sum(int(m.get("capacity") or 0) for m in medias)
    used = sum(int(m.get("used") or 0) for m in medias)
    states = {}
    for m in medias:
        st = m.get("state") or "unknown"
        states[st] = states.get(st, 0) + 1
    by_state = [{"state": st, "text": _tape_state_text(st), "count": n}
                for st, n in sorted(states.items(),
                                    key=lambda kv: (TAPE_MEDIA_STATE_ORDER.index(kv[0])
                                                    if kv[0] in TAPE_MEDIA_STATE_ORDER
                                                    else 99, kv[0]))]
    libs = libraries or []
    return {
        "library_count": len(libs),
        "drive_count": sum(int(l.get("drives") or 0) for l in libs),
        "slot_count": sum(int(l.get("slots") or 0) for l in libs),
        "media_count": len(medias),
        "total_size": total,
        "used_size": used,
        "free_size": max(total - used, 0),
        "used_percent": round(used * 100.0 / total, 1) if total else 0.0,
        "by_state": by_state,
        "fault_count": sum(1 for m in medias if m.get("media_fault")),
    }


def summarize_storage(pools):
    """按存储节点去重汇总容量。

    同一存储节点上的多个资源池（如内建 catalog 池与备份存储池）共享同一
    物理存储，直接相加会重复计算，故按 host 去重后累加。
    """
    seen, total, used, free = set(), 0, 0, 0
    for p in pools:
        key = p.get("host") or p.get("host_uuid") or "pool:%s" % p.get("uuid")
        if key in seen:
            continue
        seen.add(key)
        total += int(p.get("total_size") or 0)
        used += int(p.get("used_size") or 0)
        free += int(p.get("free_size") or 0)
    return {
        "total_size": total,
        "used_size": used,
        "free_size": free,
        "used_percent": round(used * 100.0 / total, 1) if total else 0.0,
        "pool_count": len(pools),
        "node_count": len(seen),
    }


def collect_platform_stats(platform_id=None):
    """首页总览用的一站式统计（每套平台只登录一次）。

    汇总：存储容量（总/已用/空闲/使用率）与策略数（总量/在线/离线）。
    同时给出每套平台的独立小计（platforms 列表），供前端按平台切换展示。
    返回 (stats, errors)。
    """
    stats = {
        "total_size": 0, "used_size": 0, "free_size": 0, "used_percent": 0.0,
        "pool_count": 0, "node_count": 0, "platform_count": 0, "platform_ok": 0,
        "job_total": 0, "job_online": 0, "job_offline": 0, "job_abnormal": 0,
        "pools": [],
        "platforms": [],
    }
    errors = []
    for conn in load_conns(platform_id):
        entry = {
            "platform_id": conn.get("id"),
            "platform_name": conn.get("name") or ("平台 #%s" % conn.get("id")),
            "ok": False, "error": "",
        }
        stats["platform_count"] += 1
        try:
            session, headers = login(conn)
            base = conn["base_url"]
            pools = parse_storage_pools(get_pools(session, headers, base), conn)
            jobs = get_jobs(session, headers, base)
        except Exception as exc:  # noqa: BLE001
            log("获取平台统计失败:", conn.get("name"), exc)
            entry["error"] = str(exc)[:200]
            errors.append({"platform_id": conn.get("id"),
                           "platform_name": conn.get("name"),
                           "msg": str(exc)[:200]})
            stats["platforms"].append(entry)
            continue

        stats["platform_ok"] += 1
        entry["ok"] = True
        stats["pools"].extend(pools)
        entry.update(summarize_storage(pools))
        entry["job_total"] = len(jobs)
        entry["job_online"] = sum(1 for j in jobs if job_online(j.get("state")))
        entry["job_offline"] = entry["job_total"] - entry["job_online"]
        entry["job_abnormal"] = sum(1 for j in jobs if job_abnormal(j))
        stats["platforms"].append(entry)

        for j in jobs:
            stats["job_total"] += 1
            if job_online(j.get("state")):
                stats["job_online"] += 1
            else:
                stats["job_offline"] += 1
            if job_abnormal(j):
                stats["job_abnormal"] += 1

    stats.update(summarize_storage(stats["pools"]))
    return stats, errors


# --------------------------------------------------------------------------
# 平台告警（对应控制台「告警」页，接口 GET /d2/r/v2/alerts）
# --------------------------------------------------------------------------
ALERT_LEVEL_LABEL = {
    "DEBUG": "调试", "INFO": "消息", "WARNING": "警告",
    "ERROR": "错误", "CRITICAL": "紧急", "EMERGENCY": "致命",
}
# 级别由低到高，用于「异常告警」判定（>= WARNING 视为需要关注）
ALERT_LEVEL_ORDER = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL", "EMERGENCY"]
ALERT_FACILITY_LABEL = {
    "backupd": "备份服务器", "storaged": "存储服务器", "agent": "客户端",
    "common": "通用", "boc": "基础设施", "seserver": "备份服务器",
}

# 平台只提供结构化错误码，可读文案由前端 locales/<lang>/alert.json 渲染。
# 平台不可达时用内置码表兜底（只覆盖最常见的作业态）。
_ALERT_FALLBACK_I18N = {
    "_common": {
        "1": ["作业开始", "作业开始。"],
        "2": ["作业完成", "作业完成。"],
        "3": ["作业失败", "作业失败！"],
    }
}
_ALERT_I18N_CACHE = {"key": None, "data": None, "ts": 0.0}
ALERT_I18N_TTL = 6 * 3600          # 文案表缓存 6 小时
ALERT_SYNC_LIMIT = int(os.environ.get("TYBF_ALERT_LIMIT", "500"))
_PLACEHOLDER_RE = re.compile(r"%\d+%")
_HANDLEBAR_RE = re.compile(r"\{\{\w+\}\}")


def fetch_alert_i18n(conn, force=False, ttl=ALERT_I18N_TTL):
    """拉取平台前端的告警文案表（facility/module/code -> 可读文案）。

    路径 /d2/backupd/locales/<lang>/alert.json，无需登录即可访问。
    带进程内缓存；失败时返回内置兜底码表（保证不抛异常）。
    """
    key = conn.get("id") or conn.get("base_url")
    now = time.time()
    if (not force and _ALERT_I18N_CACHE["data"] is not None
            and _ALERT_I18N_CACHE["key"] == key
            and now - _ALERT_I18N_CACHE["ts"] < ttl):
        return _ALERT_I18N_CACHE["data"]

    data = None
    for lang in ("zh-CN", "en-US"):
        try:
            r = requests.get(conn["base_url"] + "/d2/backupd/locales/%s/alert.json" % lang,
                             verify=conn.get("verify", False), timeout=20)
            if r.status_code == 200 and r.text.lstrip().startswith("{"):
                data = r.json()
                break
        except Exception as exc:  # noqa: BLE001
            log("拉取告警文案失败:", lang, exc)
    if not isinstance(data, dict):
        return _ALERT_FALLBACK_I18N

    common = dict(_ALERT_FALLBACK_I18N["_common"])
    common.update(data.get("_common") or {})
    data["_common"] = common
    _ALERT_I18N_CACHE.update({"key": key, "data": data, "ts": now})
    return data


def _fill_alert_placeholders(tpl, params):
    """替换文案占位符：列表参数替换 %1%..%9%，字典参数替换 {{key}}。"""
    if isinstance(params, (list, tuple)):
        def _rep(m):
            try:
                idx = int(m.group(0).strip("%")) - 1
            except ValueError:
                return ""
            if 0 <= idx < len(params):
                v = params[idx]
                return "" if v is None else str(v)
            return ""
        return _PLACEHOLDER_RE.sub(_rep, tpl)
    if isinstance(params, dict):
        return _HANDLEBAR_RE.sub(
            lambda m: "" if params.get(m.group(0)[2:-2]) is None
            else str(params.get(m.group(0)[2:-2])), tpl)
    return _PLACEHOLDER_RE.sub("", tpl)


def render_alert_message(row, i18n=None):
    """复刻控制台 AlertUtil.formatterErrorObj：把结构化错误码渲染成可读文案。"""
    i18n = i18n or _ALERT_FALLBACK_I18N
    err = row.get("error")
    if not isinstance(err, dict):
        return (row.get("message") or "-")[:500]

    code = err.get("code")
    facility = err.get("facility") or "unknown"
    module = err.get("module") or "unknown"
    params = row.get("params")
    if params is None:
        params = err.get("params")
    if params is None:
        params = ["-"]

    if err.get("common"):
        entry = (i18n.get("_common") or {}).get(str(code))
        tpl = entry[1] if entry else None
        # 平台特例：code=3 且 %1% 为 -1 时使用「作业失败！」通用文案
        if code == 3 and isinstance(params, (list, tuple)) and params and params[0] == -1:
            tpl = "作业失败！"
    elif facility == "unknown":
        tpl = err.get("message") or row.get("message")
    else:
        entry = ((i18n.get(facility) or {}).get(module) or {}).get(str(code))
        tpl = ((entry[1] if entry else None)
               or err.get("message") or row.get("message"))

    text = _fill_alert_placeholders(tpl or "%1%", params).strip()
    if not text or text == "%1%":
        text = err.get("message") or "%s/%s 错误码 %s" % (facility, module, code)
    return text[:500]


def _parse_alert_time(value):
    """'YYYY-MM-DD HH:MM:SS'（UTC）-> naive datetime。"""
    if not value:
        return None
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
        try:
            return datetime.strptime(str(value)[:19], fmt)
        except Exception:  # noqa: BLE001
            continue
    return None


def parse_alerts(rows, conn=None, i18n=None):
    """把平台告警原始行规整为可入库的字典列表。"""
    out = []
    for r in rows or []:
        err = r.get("error") or {}
        host = r.get("host") or {}
        job = r.get("job") or {}
        params = r.get("params") if isinstance(r.get("params"), dict) else {}
        out.append({
            "alert_uuid": r.get("uuid") or "",
            "alert_id": int(r.get("id") or 0),
            "created_on": _parse_alert_time(r.get("created_on")),
            "level": (err.get("level") or "INFO").upper(),
            "facility": err.get("facility") or "",
            "module": err.get("module") or "",
            "message_type": err.get("message_type") or "",
            "error_code": r.get("slim_error_id") or "",
            "message": render_alert_message(r, i18n),
            "source": (r.get("source") or "")[:100],
            "host_uuid": r.get("host_uuid") or host.get("uuid") or "",
            "host_name": (host.get("nodename") or host.get("alias")
                          or params.get("host_name") or "")[:100],
            "job_uuid": r.get("job_uuid") or "",
            "job_name": (job.get("name") or "")[:200],
        })
    return out


def fetch_alerts(conn, limit=ALERT_SYNC_LIMIT):
    """从指定平台拉取最新 limit 条告警。

    返回 (alerts, window_full)：window_full=True 表示本次结果被 limit 截断，
    说明平台还有更早的告警未取到（同步时据此决定是否清理本地过期记录）。
    """
    session, headers = login(conn)
    base = conn["base_url"]
    rows = session.get(base + "/d2/r/v2/alerts",
                       params={"scope": "all", "sort": "-created_on", "limit": limit},
                       headers=headers,
                       verify=conn.get("verify", False),
                       timeout=40).json().get("rows") or []
    i18n = fetch_alert_i18n(conn)
    return parse_alerts(rows, conn, i18n), len(rows) >= limit


def collect_alerts(platform_id=None, limit=ALERT_SYNC_LIMIT):
    """汇总多套平台的告警。返回 (list[(conn, alerts, window_full)], errors)。"""
    result, errors = [], []
    for conn in load_conns(platform_id):
        try:
            items, window_full = fetch_alerts(conn, limit)
            result.append((conn, items, window_full))
        except Exception as exc:  # noqa: BLE001
            log("获取平台告警失败:", conn.get("name"), exc)
            errors.append({"platform_id": conn.get("id"),
                           "platform_name": conn.get("name"),
                           "msg": str(exc)[:200]})
    return result, errors


def ts_to_iso(ts):
    """平台时间戳（秒）转 ISO 字符串。"""
    try:
        ts = int(ts)
    except (TypeError, ValueError):
        return ""
    if ts <= 0:
        return ""
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


# --------------------------------------------------------------------------
# 本地目录索引（*.cat）解析
# --------------------------------------------------------------------------
def locate_catalog_file(set_info, pool_location):
    """定位备份集的 .cat 目录索引文件。

    存储端磁盘布局：<data_root>/<pool_dir>/<host_uuid>/<minor_resource_id>/
                    <set_uuid>/<minor_resource_id>.<seq>.cat
    其中 <pool_dir> 由存储池访问地址 /d2/data/ 之后的部分得到；地址不可用时
    在数据根目录下按备份集 URI 搜索。
    """
    uri = (set_info.get("uri") or "").replace("\\", "/").strip("/")
    minor = set_info.get("minor_resource_id") or ""
    seq = set_info.get("seq") or 1
    set_uuid = set_info.get("_set_uuid") or ""
    if not (uri and minor):
        return None, "缺少备份集定位信息"

    names = ["%s.%s.cat" % (minor, seq), "%s.cat" % minor]

    bases = []
    m = re.search(r"/d2/data/?(.*)$", pool_location or "")
    if m and m.group(1).strip("/"):
        bases.append(os.path.join(STORAGED_DATA_ROOT, m.group(1).strip("/")))
    if pool_location and pool_location.startswith("/") and os.path.isdir(pool_location):
        bases.append(pool_location)
    # 兜底：遍历数据根目录下各存储池目录
    bases.append(os.path.join(STORAGED_DATA_ROOT, "*"))

    for base in bases:
        for name in names:
            hits = sorted(glob.glob(os.path.join(base, uri, name)))
            if hits:
                return hits[0], ""

    # 再兜底：按备份集 UUID 目录搜索
    if set_uuid:
        for name in names:
            hits = sorted(glob.glob(os.path.join(
                STORAGED_DATA_ROOT, "*", "*", "*", set_uuid, name)))
            if hits:
                return hits[0], ""
    return None, "未找到备份集目录索引文件"


def parse_catalog(path):
    """解析 .cat（MTF 目录块）中的卷标记与文件/目录条目。"""
    with open(path, "rb") as fh:
        data = fh.read()

    hits = [(m.start(), m.group().decode()) for m in _MARKER_RE.finditer(data)]
    volume = ""
    entries = []

    for idx, (pos, kind) in enumerate(hits):
        end = hits[idx + 1][0] if idx + 1 < len(hits) else len(data)
        body = data[pos + len(kind):end]
        runs = []
        for m in _RUN_RE.finditer(body):
            txt = m.group().decode("utf-8", "ignore").strip().strip("@")
            if not txt or txt in _CAT_MARKERS:
                continue
            runs.append(txt)
        if kind == "VOLB":
            for txt in runs:
                if re.match(r"^[A-Za-z]:[\\/]?$", txt) or txt.startswith("/"):
                    volume = txt
                    break
        elif kind in ("DIRB", "FILE"):
            if not runs:
                continue
            name = max(runs, key=len)
            if len(name) < 2 or name in _CAT_MARKERS:
                continue
            name = decode_fs_name(name)
            sep = "\\" if re.match(r"^[A-Za-z]:", volume) else "/"
            full = name
            if volume and (sep not in name and "/" not in name):
                full = volume.rstrip("\\/") + sep + name
            entries.append({
                "name": name,
                "path": decode_fs_name(full),
                "dir": kind == "DIRB",
                "size": 0,
                "mtime": "",
            })
    return volume, entries


def _get_set_files_with_conn(conn, resource_uuid, set_uuid, agent=""):
    """在单套平台上取备份集文件清单；平台未找到该备份集时返回 None。"""
    session, headers = login(conn)
    base = conn["base_url"]
    info = fetch_set_info(session, headers, base, resource_uuid, set_uuid)
    if info is None:
        return None
    info["_set_uuid"] = set_uuid
    info["platform_name"] = conn.get("name") or ""

    module = platform_module(agent or info.get("agent"))
    files = try_platform_fs_list(session, headers, base, info, module)
    if files is not None:
        return {"source": "platform", "files": files, "note": "", "set": info}

    pool_location = fetch_pool_location(session, headers, base, info.get("pool_uuid"))
    cat_path, err = locate_catalog_file(info, pool_location)
    if not cat_path:
        return {"source": "none", "files": [], "note": err or "目录索引不可用", "set": info}

    volume, entries = parse_catalog(cat_path)
    note = ("平台文件浏览接口暂不可用（平台侧数据库表结构缺列），"
            "本清单读取自备份集目录索引 %s" % os.path.basename(cat_path))
    return {"source": "catalog", "files": entries, "note": note,
            "set": info, "volume": volume}


def get_set_files(resource_uuid, set_uuid, agent="", platform_id=None):
    """获取备份集内的文件清单（支持多平台）。

    指定 platform_id 时只查该平台；否则依次尝试各启用平台，取首个命中结果。
    返回 dict: {source, files, note, set}
    """
    conns = load_conns(platform_id)
    if not conns:
        return {"source": "none", "files": [], "note": "未配置平台或平台已禁用", "set": None}
    last_err = ""
    for conn in conns:
        try:
            result = _get_set_files_with_conn(conn, resource_uuid, set_uuid, agent)
        except Exception as exc:  # noqa: BLE001
            log("平台文件清单查询失败:", conn.get("name"), exc)
            last_err = str(exc)[:200]
            continue
        if result is not None:
            return result
    if last_err:
        return {"source": "none", "files": [], "note": "查询失败：%s" % last_err, "set": None}
    return {"source": "none", "files": [], "note": "平台上未找到该备份集", "set": None}


# --------------------------------------------------------------------------
# 在线客户端（主机/代理端）
# --------------------------------------------------------------------------
def fetch_platform_hosts(platform_id=None, only_online=True):
    """拉取指定平台（或全部启用平台）的客户端列表。

    返回 [{uuid, name, ip, nodename, os, online, platform_id, platform_name}]。
    only_online=True 时只保留 online=True 的客户端。
    """
    out = []
    for conn in load_conns(platform_id):
        try:
            s, headers = login(conn)
            base = conn["base_url"]
            r = s.get(base + "/d2/r/v2/hosts", headers=headers,
                      verify=conn.get("verify", False), timeout=15)
            rows = r.json().get("rows") or []
        except Exception as exc:
            log("获取客户端列表失败:", conn.get("name"), exc)
            continue
        for h in rows:
            online = bool(h.get("online"))
            if only_online and not online:
                continue
            name = h.get("alias") or h.get("nodename") or h.get("address") or ""
            out.append({
                "uuid": h.get("uuid") or "",
                "name": name,
                "ip": h.get("address") or "",
                "nodename": h.get("nodename") or "",
                "os": h.get("sysname") or h.get("system") or "",
                "online": online,
                # state: registered=已注册 / unregistered=未注册（平台侧更稳的可用性判据，
                # online 字段实测多为 False，不能直接当"离线"用）
                "state": h.get("state") or "",
                "platform_id": conn.get("id"),
                "platform_name": conn.get("name"),
                "version": (h.get("version") or "").strip(),
                "last_connect": h.get("last_connect_time") or "",
            })
    return out


# --------------------------------------------------------------------------
# 浏览客户端主机文件目录（工单"备份内容"勾选）
# --------------------------------------------------------------------------
try:
    from django.core.cache import cache
except Exception:  # 脱离 Django 环境时降级为不缓存
    cache = None

_FS_INST_CACHE_TTL = 300  # 主机 file 实例解析结果缓存秒数


def _pick_file_instance(instances):
    """从主机实例列表中挑出文件备份实例（type 含 file，优先精确匹配）。"""
    exact = [i for i in instances if str(i.get("type") or "") == "file"]
    if exact:
        return exact[0]
    fuzzy = [i for i in instances if "file" in str(i.get("type") or "")]
    return fuzzy[0] if fuzzy else None


def browse_host_fs(platform_id=None, host_uuid="", host_ip="", path=""):
    """浏览指定客户端主机的文件目录（鼎甲 instance/action 的 list 动作）。

    host_uuid / host_ip 二选一（uuid 优先）。path 为空字符串时返回盘符/根列表。
    返回 {"path": path, "sep": 路径分隔符, "entries": [{name,type,size,mtime}]}，
    type 取值 drive / dir / file。
    """
    conns = load_conns(platform_id)
    if not conns:
        raise RuntimeError("未找到可用的平台配置")
    conn = conns[0]
    base = conn["base_url"]
    s, headers = login(conn)
    verify = conn.get("verify", False)

    # 1. 定位主机（uuid 优先，其次 IP / 主机名）
    r = s.get(base + "/d2/r/v2/hosts", headers=headers, verify=verify, timeout=20)
    rows = r.json().get("rows") or []
    host = None
    for h in rows:
        if host_uuid and h.get("uuid") == host_uuid:
            host = h
            break
    if host is None:
        for h in rows:
            if host_ip and host_ip in (h.get("address"), h.get("alias"),
                                       h.get("nodename")):
                host = h
                break
    if host is None:
        raise RuntimeError("平台上未找到主机 %s" % (host_uuid or host_ip))
    hu = host["uuid"]

    # 2. 定位该主机的 file 实例（带 5 分钟缓存，省两次平台请求）
    cache_key = "tybf:fsinst:%s:%s" % (conn.get("id"), hu)
    inst = cache.get(cache_key) if cache else None
    if inst is None:
        r = s.get(base + "/d2/r/v2/instances",
                  params={"scope": "all", "host_uuid": hu,
                          "account_info": 1, "cmode": "rb_orm_rows"},
                  headers=headers, verify=verify, timeout=20)
        inst_rows = r.json().get("rows") or []
        found = _pick_file_instance(inst_rows)
        if not found:
            raise RuntimeError("该主机没有文件(file)备份实例，无法浏览目录")
        inst = {"uuid": found.get("uuid"), "name": found.get("name")}
        if cache:
            cache.set(cache_key, inst, _FS_INST_CACHE_TTL)

    # 3. list 动作列目录
    r = s.post(base + "/d2/r/v2/instance/action",
               params={"uuid": inst["uuid"], "name": "list", "timeout": 60},
               json={"instance": inst["name"], "path": path or ""},
               headers=headers, verify=verify, timeout=(10, 90))
    if r.status_code != 200:
        try:
            msg = r.json().get("error", {}).get("message", r.text[:120])
        except Exception:
            msg = r.text[:120]
        raise RuntimeError("浏览目录失败：%s" % msg)
    items = r.json()
    if not isinstance(items, list):
        items = items.get("result") or items.get("rows") or []

    entries = []
    for it in items:
        if not isinstance(it, dict):
            continue
        if it.get("drive"):
            name, etype = it["drive"], "drive"
        elif it.get("dir"):
            name, etype = it["dir"], "dir"
        elif it.get("file"):
            name, etype = it["file"], "file"
        else:
            # 兜底：fs_name 可能是百分号编码，name 字段一般是已解码的
            name = it.get("name") or urllib.parse.unquote(it.get("fs_name") or "")
            ft = str(it.get("file_type") or "")
            etype = "dir" if ft in ("directory", "dir") else "file"
        if not name:
            continue
        entries.append({
            "name": name,
            "type": etype,
            "size": it.get("size") or 0,
            "mtime": it.get("mtime") or "",
        })

    # 排序：盘符 → 目录 → 文件，同类型按名称
    order = {"drive": 0, "dir": 1, "file": 2}
    entries.sort(key=lambda e: (order.get(e["type"], 3), str(e["name"]).lower()))

    # 4. 推断路径分隔符
    if "\\" in (path or "") or any(e["type"] == "drive" for e in entries):
        sep = "\\"
    elif (path or "").startswith("/") or "/" in (path or ""):
        sep = "/"
    else:
        sep = "/"

    return {"path": path or "", "sep": sep, "entries": entries}


# --------------------------------------------------------------------------
# 创建文件备份策略（工单执行）
# --------------------------------------------------------------------------
PLAN_DAY_CODE = {"周一": 1, "周二": 2, "周三": 3, "周四": 4,
                 "周五": 5, "周六": 6, "周日": 0}   # 平台 schedule.days：0=周日


def find_host_on_platform(session, headers, base, host_uuid="", host_ip="", verify=False):
    """按 uuid / IP / 别名在平台上定位客户端主机，找不到返回 None。"""
    r = session.get(base + "/d2/r/v2/hosts", headers=headers,
                    verify=verify, timeout=20)
    rows = r.json().get("rows") or []
    for h in rows:
        if host_uuid and h.get("uuid") == host_uuid:
            return h
    for h in rows:
        if host_ip and host_ip in (h.get("address"), h.get("alias"),
                                   h.get("nodename")):
            return h
    return None


def find_file_resource(session, headers, base, host_uuid, verify=False):
    """找主机的文件(file)备份资源（uuid 即实例 uuid，module 即 agent 标识）。

    注意：resource 顶层没有 type 字段，file 类型要看 instances[].type。
    """
    r = session.get(base + "/d2/r/v2/resources",
                    params={"scope": "all", "registry_info": 1,
                            "cmode": "rb_orm_rows"},
                    headers=headers, verify=verify, timeout=30)
    for row in r.json().get("rows") or []:
        for inst in row.get("instances") or []:
            if (inst.get("host_uuid") == host_uuid
                    and str(inst.get("type") or "") == "file"):
                return row
    return None


def find_pool_by_name(session, headers, base, pool_name, verify=False):
    """按名称找存储池，返回池对象（含 uuid/location 等），找不到返回 None。"""
    r = session.get(base + "/d2/r/v2/storage/pools",
                    params={"scope": "all"}, headers=headers,
                    verify=verify, timeout=30)
    for p in r.json().get("rows") or []:
        if p.get("name") == pool_name:
            return p
    return None


def find_pool_uuid_by_name(session, headers, base, pool_name, verify=False):
    """按名称找存储池 uuid，找不到返回空串。"""
    p = find_pool_by_name(session, headers, base, pool_name, verify=verify)
    return (p or {}).get("uuid") or ""


def build_job_schedule(plan_type, start_time, week_days=None):
    """把工单计划参数转成平台 schedule 结构。

    每周 → {type: weekly, days: [0-6]}（0=周日）；每月 → 每月 1 号执行；
    一次 → {type: once}。start 统一为 HH:MM:SS。
    """
    start = (start_time or "02:00").strip()
    if len(start.split(":")) == 2:
        start += ":00"
    if plan_type == "每周":
        days = sorted({PLAN_DAY_CODE.get(d, 1) for d in (week_days or [])})
        return {"type": "weekly", "start": start, "interval": 1,
                "days": days or [1]}
    if plan_type == "每月":
        return {"type": "monthly", "start": start, "interval": 1,
                "months": list(range(1, 13)), "days": [1]}
    return {"type": "once", "start": start}


def create_minor_resource(session, headers, base, resource_uuid, name, content,
                          exclusion=None, verify=False):
    """在平台上创建文件备份源（minor resource），返回 minor_resource_id。

    备份内容条目格式为 {fs_name: 路径, name: 路径}（与控制台保存作业一致），
    表 minor_resource 强制要求 minor_resource_id 字段，需客户端生成。
    """
    import uuid as _uuid
    minor_id = _uuid.uuid4().hex
    payload = {
        "minor_resource_id": minor_id,
        "name": name,
        "resource_uuid": resource_uuid,
        "extended_attrs": {
            "entries": [{"fs_name": p, "name": p} for p in (content or []) if p],
            "exclusion": list(exclusion or ["*.tmp"]),
        },
    }
    r = session.post(base + "/d2/r/resources/minor", json=payload,
                     headers=headers, verify=verify, timeout=30)
    try:
        data = r.json()
    except Exception:  # noqa: BLE001
        data = {}
    if r.status_code != 200 or (data.get("error") or {}).get("code") != 0:
        msg = (data.get("error") or {}).get("message", "") or r.text[:200]
        raise RuntimeError("创建备份源失败：%s" % msg)
    return minor_id


def get_job_state(session, headers, base, job_uuid, verify=False):
    """查询作业当前状态，返回 (state, message)。"""
    r = session.get(base + "/d2/r/v2/jobs",
                    params={"scope": "all", "IN_uuid": job_uuid},
                    headers=headers, verify=verify, timeout=30)
    for row in r.json().get("rows") or []:
        if row.get("id") == job_uuid:
            return row.get("state") or "", row.get("message") or ""
    return "", ""


def delete_file_backup_job(session, headers, base, job_uuid, minor_id=None,
                           verify=False):
    """删除作业；若提供备份源 uuid，一并删除（需先查其数字 id）。"""
    try:
        session.delete(base + "/d2/r/v2/jobs", params={"IN_uuid": job_uuid},
                       headers=headers, verify=verify, timeout=30)
    except Exception:  # noqa: BLE001
        pass
    if minor_id:
        try:
            r = session.get(base + "/d2/r/resources/minor",
                            params={"minor_resource_id": minor_id},
                            headers=headers, verify=verify, timeout=30)
            rows = r.json().get("rows") or []
            if rows:
                session.delete(base + "/d2/r/resources/minor",
                               params={"id": rows[0].get("id")},
                               headers=headers, verify=verify, timeout=30)
        except Exception:  # noqa: BLE001
            pass


def create_file_backup_job(platform_id=None, name="", host_label="", host_ip="",
                           content=None, pool_name="", backup_type="全量备份",
                           plan_type="每周", start_time="02:00", week_days=None):
    """在指定鼎甲平台上创建文件备份策略（备份作业）。

    参数来自工单备份配置：host_label 形如 "主机名(IP)"，content 为勾选的
    路径列表，backup_type 全量备份/增量备份，plan_type 每周/每月/一次。
    流程：先创建备份源（minor resource，备份内容落库，控制台编辑页可见勾选），
    再创建引用该备份源的作业；创建后短暂轮询派发结果。
    成功返回 {"job_uuid", "name", "state", "state_message"}；失败抛 RuntimeError。
    """
    conns = load_conns(platform_id)
    if not conns:
        raise RuntimeError("未找到可用的平台配置")
    conn = conns[0]
    base = conn["base_url"]
    verify = conn.get("verify", False)
    s, headers = login(conn)

    # 1. 主机：优先用显式 IP，否则从 "名(IP)" 标签里解析
    if not host_ip:
        m = re.search(r"\(([^()]+)\)\s*$", host_label or "")
        host_ip = m.group(1).strip() if m else (host_label or "").strip()
    host = find_host_on_platform(s, headers, base, host_ip=host_ip, verify=verify)
    if host is None:
        raise RuntimeError("平台上未找到主机 %s" % host_ip)

    # 2. 文件备份资源（uuid 即备份源 resource id）
    res = find_file_resource(s, headers, base, host["uuid"], verify=verify)
    if res is None:
        raise RuntimeError("该主机没有文件(file)备份实例，无法创建文件备份策略")

    # 3. 存储池（取 uuid 与 location，location 为派发到 agent 所需的数据端点）
    pool = find_pool_by_name(s, headers, base, pool_name, verify=verify)
    if not pool:
        raise RuntimeError("平台上未找到存储池「%s」" % pool_name)
    pool_uuid = pool.get("uuid") or ""

    # 4. 备份内容条目与备份类型
    #    subtype 映射（2026-10-08 对照控制台手动作业修正）：
    #    全量备份=full；增量备份=incremental（控制台显示「增量备份」）；
    #    diff 是「差量备份」，之前误用导致列表类型显示 backup.diff
    paths = [p for p in (content or []) if p]
    if not paths:
        raise RuntimeError("备份内容为空，无法创建备份策略")
    subtype = "incremental" if (backup_type or "").startswith("增量") else "full"

    # 5. 备份源：全量自建备份源；增量备份优先复用「基准全备」作业的备份源
    #    （与控制台手动创建增量作业一致：source 引用同名 _full 作业的
    #    minor_resource_id 并内联 entries，控制台「基准全备」正确关联到全备作业）
    own_minor = False
    minor_id = ""
    minor_name = name
    source_entries = []
    if subtype == "incremental" and name.endswith("_diff"):
        full_name = name[:-len("_diff")] + "_full"
        for j in get_jobs(s, headers, base):
            if (j.get("name") == full_name and j.get("subtype") == "full"
                    and j.get("host_id") == host["uuid"]
                    and (j.get("target") or {}).get("id") == pool_uuid):
                src = j.get("source") or {}
                minor_id = src.get("minor_resource_id") or ""
                minor_name = src.get("minor_resource_name") or full_name
                break
        if minor_id:
            source_entries = [{"fs_name": p, "name": p} for p in paths]
    if not minor_id:
        minor_id = create_minor_resource(s, headers, base, res.get("uuid"), name,
                                         paths, verify=verify)
        minor_name = name
        own_minor = True

    job = {
        "name": name,
        "type": "backup",
        "subtype": subtype,
        "agent": res.get("module") or (
            "backup.file.windows-x86"
            if "win" in (host.get("sysname") or "").lower()
            else "backup.file.linux-x86"),
        "host_id": host["uuid"],
        "source": {"id": res.get("uuid"), "minor_resource_id": minor_id,
                   "minor_resource_name": minor_name, "name": "file"},
        "target": {"id": pool_uuid, "location": pool.get("location") or "",
                   "name": pool_name},
        "view": "backup",
        # 以下字段与控制台手动创建成功的作业保持一致（缺省会导致派发失败）
        "tags": [],
        "dest_rate_limits": [],
        "src_rate_limits": [],
        "max_seconds_retry": 600,
        "retry_count": 0,
        "resumption_buffer_size": 10485760,
        "precondition": "",
        "options": {"backup_read": True, "cache_dir": "", "channels": 1,
                    "compression": "lzop", "exclusion": ["*.tmp"],
                    "ignore_snapshot_error": True, "post_snapshot_action": "",
                    "pre_snapshot_action": "", "reparse_point_types": [],
                    "scan_file_threads": 1, "snapshot": True,
                    "vss_provider": "", "vss_provider_name": ""},
        "schedule": build_job_schedule(plan_type, start_time, week_days),
    }
    if source_entries:
        # 与控制台手动创建一致：复用基准全备备份源时内联 entries
        job["source"]["entries"] = source_entries
    r = s.post(base + "/d2/r/v2/jobs", params={"response_body_type": "object"},
               json=job, headers=headers, verify=verify, timeout=60)
    try:
        data = r.json()
    except Exception:  # noqa: BLE001
        data = {}
    if r.status_code != 200 or not data.get("id"):
        try:
            msg = (r.json().get("error") or {}).get("message", "") or r.text[:200]
        except Exception:  # noqa: BLE001
            msg = r.text[:200]
        raise RuntimeError("创建备份策略失败：%s" % msg)
    log("已创建文件备份策略:", name, data["id"])

    # 6. 轮询派发结果（约 100 秒；成功通常 <10s，失败一般在 40-90s 内报 error）
    state, state_msg = "", ""
    for _ in range(25):
        time.sleep(4)
        state, state_msg = get_job_state(s, headers, base, data["id"], verify=verify)
        if state in ("idle", "error", "completed", "running"):
            break
    if state == "error":
        # 派发失败：回滚删除作业；仅删除自建的备份源（复用基准全备的不能动）
        delete_file_backup_job(s, headers, base, data["id"],
                               minor_id if own_minor else None, verify=verify)
        raise RuntimeError("平台派发失败：%s（已自动回滚删除该策略）"
                           % (state_msg or "未知原因"))
    return {"job_uuid": data["id"], "name": name,
            "state": state, "state_message": state_msg}
