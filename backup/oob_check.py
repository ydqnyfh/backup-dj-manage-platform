# -*- coding: utf-8 -*-
"""存储服务器带外探测（Redfish / TCP），供实时巡检与每日巡检报告共用。"""

OOB_PROBE_PORTS = (443, 80, 623)   # HTTPS-Redfish / HTTP / IPMI
OOB_TIMEOUT = 6


def probe_oob_one(oob_address, username, password):
    """探测单个带外地址：TCP 可达性 → Redfish 登录 → 硬件健康。

    返回 dict: reachable/auth_ok/redfish/health/msg/latency_ms
    """
    import socket
    import time as _time

    import requests as _rq
    from requests.packages.urllib3.exceptions import InsecureRequestWarning  # noqa

    _rq.packages.urllib3.disable_warnings(InsecureRequestWarning)

    out = {"reachable": False, "auth_ok": False, "redfish": False,
           "health": "", "msg": "", "latency_ms": 0}
    t0 = _time.time()
    host = (oob_address or "").strip()
    if not host:
        out["msg"] = "未登记带外地址"
        return out

    # 1) TCP 可达性
    last_err = ""
    for port in OOB_PROBE_PORTS:
        try:
            with socket.create_connection((host, port), timeout=4):
                out["reachable"] = True
                out["msg"] = "端口 %s 可达" % port
                break
        except OSError as exc:
            last_err = str(exc)[:80]
    out["latency_ms"] = int((_time.time() - t0) * 1000)
    if not out["reachable"]:
        out["msg"] = "不可达（443/80/623 均不通：%s）" % last_err
        return out

    # 2) Redfish 登录
    auth = (username, password) if username else None
    base = None
    for scheme in ("https", "http"):
        try:
            r = _rq.get("%s://%s/redfish/v1/" % (scheme, host), auth=auth,
                        verify=False, timeout=OOB_TIMEOUT)
        except Exception:  # noqa: BLE001
            continue
        if r.status_code == 401:
            out["msg"] = "带外可达，但账号或密码错误（401）"
            return out
        if r.status_code < 400:
            base = "%s://%s/redfish/v1" % (scheme, host)
            out["redfish"] = True
            out["auth_ok"] = True
            break
        if r.status_code == 404:
            out["msg"] = "带外可达，但未开放 Redfish（404）"
            return out
        last_err = "HTTP %s" % r.status_code
    if not base:
        if not out["msg"]:
            out["msg"] = "带外可达，但 Redfish 探测失败（%s）" % last_err
        return out

    # 3) 硬件健康（Systems + Chassis 的 Status.Health，最多各取 4 个成员）
    healths = []
    s = _rq.Session()
    s.auth = auth
    s.verify = False
    for coll in ("Systems", "Chassis"):
        try:
            cr = s.get(base + "/" + coll, timeout=OOB_TIMEOUT)
            members = (cr.json() or {}).get("Members") or []
        except Exception:  # noqa: BLE001
            continue
        for m in members[:4]:
            try:
                dr = s.get(m["@odata.id"], timeout=OOB_TIMEOUT)
                st = ((dr.json() or {}).get("Status") or {})
                h = st.get("Health") or st.get("HealthRollup")
                if h:
                    healths.append(str(h).upper())
            except Exception:  # noqa: BLE001
                pass
    if healths:
        if any(h in ("CRITICAL", "ERROR") for h in healths):
            out["health"] = "CRITICAL"
        elif "WARNING" in healths:
            out["health"] = "WARNING"
        else:
            out["health"] = "OK"
    else:
        out["health"] = ""
    out["msg"] = "Redfish 登录成功；健康状态：%s" % (out["health"] or "未上报")
    return out


def state_of(detail):
    """归一化巡检结论：fail(不可达/账号错) / warn(硬件告警或无 Redfish) / ok。"""
    if not detail.get("reachable") or "账号" in detail.get("msg", ""):
        return "fail"
    if detail.get("health") in ("CRITICAL", "WARNING"):
        return "warn"
    if detail.get("redfish"):
        return "ok"
    return "warn"


def check_rows(rows, workers=8):
    """并发探测 StorageServerOOB 行并持久化结果，返回 [(row, detail, state)]。"""
    import json as _json
    from concurrent.futures import ThreadPoolExecutor

    from django.utils import timezone as _tz

    def _do(row):
        try:
            d = probe_oob_one(row.oob_address, row.oob_username, row.oob_password)
        except Exception as exc:  # noqa: BLE001
            d = {"reachable": False, "auth_ok": False, "redfish": False,
                 "health": "", "msg": str(exc)[:120], "latency_ms": 0}
        st = state_of(d)
        row.check_state = st
        row.check_detail = _json.dumps(d, ensure_ascii=False)
        row.checked_at = _tz.now()
        row.save(update_fields=["checked_at", "check_state", "check_detail"])
        return row, d, st

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(_do, list(rows)))
