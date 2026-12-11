# -*- coding: utf-8 -*-
"""ITSM 系统（itsm-云管平台）对接：配置读取 / 地址归一化 / 认证 / CMDB 应用系统拉取。

对接的接口（来自 ITSM CMDB 官方接口文档）：
  1) 获取 token
     POST http://<host>:8085/permission/user/login
     {"password": "...", "currentCount": 1, "userName": "ITSM"}
     -> responseBody.token
  2) 实例分页（应用系统）
     POST http://<host>:8080/ops/cmdb/instance/page/getByModelId
     {"page": {"pageNum": 1, "pageSize": 100}, "modelId": "..."}
     -> responseBody.data[] / responseBody.page.total

接口要求 password 字段是「SM4 加密后再 base64」的密文（前端 `btoa(IR(password))`）：
  * 密钥取系统配置 `encryptKey`（由环境变量 ITSM_ENCRYPT_KEY 注入），接口 `/ops/getSystemConfigList` 免登录可取
  * SM4 算法已在 backup/sm4.py 中复刻，并与前端 JS 逐字节比对通过
本模块对外仍接收**明文密码**，加密在内部完成；若用户直接填入了已加密的密文（从浏览器
请求 / ITSM 侧复制），会自动识别并原样使用，不再二次加密。
`password_report()` 做「口令形态自检」：识别「明文 / 平台加密串」，密文还会用平台密钥真的
解密校验一遍（解不出可读文本 = 密钥不匹配），只回掩码，不泄露明文。
"""
import base64
import json
import socket
from urllib.parse import urlparse

import requests
import urllib3

from . import sm4
from .models import ItsmConfig

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---- CMDB 接口默认参数（可在「系统设置 · ITSM 对接 · 高级参数」里改） ----
API_SCHEME = "http"          # ITSM 接口为 http（文档明确）
DEFAULT_LOGIN_PORT = 8085
DEFAULT_API_PORT = 8080
DEFAULT_MODEL_ID = "de6f345db9444809a1b911c4a2921449"
LOGIN_PATH = "/permission/user/login"
INSTANCE_PATH = "/ops/cmdb/instance/page/getByModelId"
CONFIG_PATH = "/ops/getSystemConfigList"      # 免登录，可读 SM4 密钥
PAGE_SIZE = 100              # 每页条数（服务端分页）
MAX_INSTANCES = 20000        # 安全上限，防止接口异常时无限翻页

# token 传递方式候选（按顺序探测）
TOKEN_MODES = ("header-token", "header-authorization", "header-bearer",
               "query-token", "cookie-token", "header-access-token")
_token_mode_cache = {"mode": None}
_encrypt_key_cache = {"key": None}


class ItsmError(Exception):
    """ITSM 对接异常（带可读的失败原因）。"""


# ---------------------------------------------------------------------------
# 地址与参数
# ---------------------------------------------------------------------------
def normalize_address(raw):
    """把用户输入的地址归一化为 (scheme, host, port)。

    支持：10.0.2.164 / 10.0.2.164:8085 / http://10.0.2.164 / itsm.company.com
    （端口优先取「高级参数」里的登录/接口端口，这里返回的 port 仅作展示/兜底）。
    """
    raw = (raw or "").strip().rstrip("/")
    if not raw:
        return "", "", 0
    if "://" not in raw:
        raw = "//" + raw          # 不带协议时先交给 urlparse 拆主机
    try:
        p = urlparse(raw)
    except ValueError:
        return "", "", 0
    scheme = (p.scheme or API_SCHEME).lower()
    host = p.hostname or ""
    if not host:
        return "", "", 0
    try:
        port = p.port or 0
    except ValueError:
        return "", "", 0
    return scheme, host, port


def _scheme(cfg):
    """显式写了 https:// 就用 https，否则用默认 http（ITSM 接口为 http）。"""
    raw = (cfg.get("address") or "").strip()
    if "://" in raw:
        s = raw.split("://", 1)[0].lower()
        if s in ("http", "https"):
            return s
    return API_SCHEME


def _host(cfg):
    return normalize_address(cfg.get("address"))[1]


def _login_url(cfg):
    port = int(cfg.get("login_port") or DEFAULT_LOGIN_PORT)
    return "%s://%s:%s%s" % (_scheme(cfg), _host(cfg), port, LOGIN_PATH)


def _instance_url(cfg):
    port = int(cfg.get("api_port") or DEFAULT_API_PORT)
    return "%s://%s:%s%s" % (_scheme(cfg), _host(cfg), port, INSTANCE_PATH)


# ---------------------------------------------------------------------------
# 配置读写
# ---------------------------------------------------------------------------
def get_config():
    """读取全局单条配置，返回 dict（含 obj 与解密后的 password）。"""
    obj = ItsmConfig.objects.order_by("id").first()
    if obj is None:
        return {"address": "", "username": "", "password": "", "timeout": 10,
                "login_port": DEFAULT_LOGIN_PORT, "api_port": DEFAULT_API_PORT,
                "model_id": DEFAULT_MODEL_ID, "obj": None}
    try:
        pwd = obj.get_password() or ""
    except Exception:  # 密文损坏时按空处理，不让设置页打不开
        pwd = ""
    return {
        "address": obj.address or "",
        "username": obj.username or "",
        "password": pwd,
        "timeout": obj.timeout or 10,
        "login_port": obj.login_port or DEFAULT_LOGIN_PORT,
        "api_port": obj.api_port or DEFAULT_API_PORT,
        "model_id": (obj.model_id or "").strip() or DEFAULT_MODEL_ID,
        "obj": obj,
    }


def merge(cfg, payload):
    """用请求参数覆盖已保存配置，得到「待测试 / 待保存」的有效配置。"""
    merged = dict(cfg)
    if payload.get("address") is not None:
        merged["address"] = (payload.get("address") or "").strip()
    if payload.get("username") is not None:
        merged["username"] = (payload.get("username") or "").strip()
    if payload.get("password"):
        merged["password"] = payload.get("password")
    for key, default, lo, hi in (("timeout", 10, 1, 120),
                                 ("login_port", DEFAULT_LOGIN_PORT, 1, 65535),
                                 ("api_port", DEFAULT_API_PORT, 1, 65535)):
        if payload.get(key) is not None:
            try:
                merged[key] = max(lo, min(int(payload.get(key) or default), hi))
            except (TypeError, ValueError):
                merged[key] = default
    if payload.get("model_id") is not None:
        merged["model_id"] = (payload.get("model_id") or "").strip() or DEFAULT_MODEL_ID
    return merged


# ---------------------------------------------------------------------------
# 认证
# ---------------------------------------------------------------------------
def _config_url(cfg):
    port = int(cfg.get("api_port") or DEFAULT_API_PORT)
    return "%s://%s:%s%s" % (_scheme(cfg), _host(cfg), port, CONFIG_PATH)


def fetch_encrypt_key(cfg):
    """取系统配置里的 SM4 密钥（encryptKey），失败则用默认值。"""
    if _encrypt_key_cache["key"]:
        return _encrypt_key_cache["key"]
    key = sm4.DEFAULT_KEY
    try:
        resp = requests.post(_config_url(cfg), json={},
                             timeout=int(cfg.get("timeout") or 10), verify=False,
                             headers={"Content-Type": "application/json"})
        rows = (resp.json().get("responseBody") or {}).get("result") or []
        for row in rows:
            if isinstance(row, dict) and row.get("key") == "encryptKey" and row.get("value"):
                key = str(row["value"])
                break
    except Exception:  # noqa: BLE001 - 取不到就用默认密钥
        key = sm4.DEFAULT_KEY
    _encrypt_key_cache["key"] = key
    return key


def looks_encrypted(pwd):
    """判断是不是前端已经加密好的密文：base64 -> JSON -> 16 个 0-255 整数（或分组）。"""
    try:
        text = base64.b64decode(str(pwd), validate=True).decode("utf-8").strip()
    except Exception:  # noqa: BLE001
        return False
    if not text.startswith("["):
        return False
    try:
        data = json.loads(text)
    except ValueError:
        return False

    def is_block(b):
        return (isinstance(b, list) and len(b) == 16
                and all(isinstance(x, int) and 0 <= x <= 255 for x in b))

    if is_block(data):
        return True
    return bool(data) and isinstance(data, list) and all(is_block(b) for b in data)


def encode_password(pwd, cfg=None):
    """明文密码 -> ITSM 登录接口要求的密文；已经是密文的原样返回。"""
    pwd = str(pwd or "")
    if looks_encrypted(pwd):
        return pwd, True
    key = fetch_encrypt_key(cfg) if cfg else sm4.DEFAULT_KEY
    return sm4.encrypt_password(pwd, key), False


def _mask(text):
    """口令掩码（只露首尾各 2 位），用于「自检」结果展示，不泄露完整口令。"""
    text = str(text or "")
    if len(text) <= 4:
        return "*" * len(text)
    return "%s%s%s" % (text[:2], "*" * (len(text) - 4), text[-2:])


def _readable(text):
    """解出的明文是否像正常口令：无替换字符、无控制字符。

    任何密钥都能把密文「解」成一堆字节，所以必须靠这一步区分
    「真的是本平台的密文」和「密钥不匹配的乱码」。
    """
    if not text:
        return False
    return "\ufffd" not in text and all(ch.isprintable() for ch in text)


def password_report(pwd, cfg=None):
    """口令形态自检：说明「这条口令会被怎么用」，并做真实性校验。

    返回 dict(mode, ok, length, mask, hint)：
      mode = encrypted（平台加密串）/ plain（明文）/ empty（未填）
      ok   = 自检是否通过（encrypted 时真的用平台密钥解密校验一遍：
             解不出可读文本 → 不是本平台的密文 / 密钥不匹配）
    只返回掩码，不返回明文。
    """
    pwd = str(pwd or "")
    if not pwd:
        return {"mode": "empty", "ok": False, "length": 0, "mask": "",
                "hint": "未填写口令"}
    if not looks_encrypted(pwd):
        return {"mode": "plain", "ok": True, "length": len(pwd), "mask": _mask(pwd),
                "hint": "按明文处理：提交前会按 ITSM 要求做 SM4 加密（明文 %d 位）" % len(pwd)}

    key = fetch_encrypt_key(cfg) if cfg else sm4.DEFAULT_KEY
    try:
        plain = sm4.decrypt_password(pwd, key)
    except ValueError as exc:
        return {"mode": "encrypted", "ok": False, "length": 0, "mask": "",
                "hint": "已识别为平台加密串，但结构不完整（%s）" % exc}
    if not _readable(plain):
        return {"mode": "encrypted", "ok": False, "length": 0, "mask": "",
                "hint": "格式像平台加密串，但用平台密钥 %s 解密后不是可读文本"
                        "——说明这不是本 ITSM 平台的密文（密钥不匹配），提交后必然登录失败" % key}
    return {"mode": "encrypted", "ok": True, "length": len(plain), "mask": _mask(plain),
            "key": key,
            "hint": "已识别为平台加密串，用平台密钥 %s 解密校验通过（明文 %d 位，%s）："
                    "将原样提交，不做二次加密" % (key, len(plain), _mask(plain))}


def do_login(cfg):
    """获取 token。返回 (token, msg)；失败时 token 为 None、msg 为原因。"""
    if not _host(cfg):
        return None, "请填写正确的 ITSM 地址"
    if not (cfg.get("username") or "").strip():
        return None, "请填写 ITSM 认证账号"
    if not cfg.get("password"):
        return None, "请填写 ITSM 认证密码"

    report = password_report(cfg.get("password"), cfg)
    cipher, pre_encrypted = encode_password(cfg.get("password"), cfg)
    payload = {
        "password": cipher,
        "currentCount": 1,
        "userName": (cfg.get("username") or "").strip(),
    }
    timeout = int(cfg.get("timeout") or 10)
    url = _login_url(cfg)
    try:
        resp = requests.post(url, json=payload, timeout=timeout, verify=False,
                             headers={"Content-Type": "application/json"})
    except Exception as exc:  # noqa: BLE001
        return None, "无法连接 ITSM 登录接口 %s（%s）" % (url, exc)

    if resp.status_code >= 400:
        return None, "ITSM 登录接口返回 HTTP %s" % resp.status_code
    try:
        data = resp.json()
    except ValueError:
        return None, "ITSM 登录接口返回非 JSON 内容（%s）" % resp.text[:120]

    if not isinstance(data, dict):
        return None, "ITSM 登录接口返回结构异常（%s）" % str(data)[:120]

    if data.get("errorCode") != 0:
        detail = data.get("message") or data.get("errorCode")
        hint = ""
        if not pre_encrypted and detail and ("base64" in str(detail) or "bits" in str(detail)):
            hint = "（密码加密方式未被接受，请改用明文密码）"
        elif report.get("mode") == "encrypted" and report.get("ok"):
            # 格式/密钥都对、服务端也接受（否则会报 base64 错），说明是「人」的问题
            hint = ("（口令形态：平台加密串、解密校验通过；请求格式已被服务端接受，"
                    "请核对「认证账号」与口令本身是否正确）")
        elif report.get("mode") == "encrypted" and not report.get("ok"):
            hint = "（口令形态：加密串但解密校验不通过——很可能不是本平台的密文）"
        return None, "ITSM 登录失败：%s%s" % (detail, hint)

    body = data.get("responseBody")
    token = ((body or {}).get("token") or "").strip() if isinstance(body, dict) else ""
    if not token:
        return None, "ITSM 登录成功但未返回 token"
    return token, "登录成功"


def _apply_token(mode, token, headers, params):
    if mode == "header-token":
        headers["token"] = token
    elif mode == "header-authorization":
        headers["Authorization"] = token
    elif mode == "header-bearer":
        headers["Authorization"] = "Bearer " + token
    elif mode == "header-access-token":
        headers["access_token"] = token
    elif mode == "query-token":
        params["token"] = token
    elif mode == "cookie-token":
        headers["Cookie"] = "token=" + token


def _fetch_page(cfg, token, model_id, page_num, mode):
    """按指定 token 传递方式取一页实例，返回 (data_list, total, ok, msg)。"""
    headers = {"Content-Type": "application/json"}
    params = {}
    _apply_token(mode, token, headers, params)
    payload = {"page": {"pageNum": page_num, "pageSize": PAGE_SIZE},
               "modelId": model_id}
    timeout = int(cfg.get("timeout") or 10)
    try:
        resp = requests.post(_instance_url(cfg), json=payload, params=params,
                             headers=headers, timeout=timeout, verify=False)
    except Exception as exc:  # noqa: BLE001
        return [], 0, False, "请求 CMDB 接口失败：%s" % exc
    try:
        data = resp.json()
    except ValueError:
        return [], 0, False, "CMDB 接口返回非 JSON（%s）" % resp.text[:120]
    if data.get("errorCode") != 0:
        return [], 0, False, data.get("message") or ("errorCode=%s" % data.get("errorCode"))
    body = data.get("responseBody") or {}
    if isinstance(body, list):
        rows, total = body, len(body)
    else:
        rows = body.get("data") or body.get("rows") or body.get("list") or []
        page = body.get("page") or {}
        total = page.get("total")
        if total is None:
            total = body.get("total", len(rows))
    try:
        total = int(total)
    except (TypeError, ValueError):
        total = len(rows)
    return rows, total, True, ""


# ---------------------------------------------------------------------------
# 应用系统实例
# ---------------------------------------------------------------------------
_SKIP_KEYS = {"modelid", "model_id", "tenantid", "tenant_id"}


def _scalar_text(v):
    if v is None or isinstance(v, (int, float, bool)):
        return v
    s = str(v)
    return s if len(s) <= 500 else s[:500] + "…"


def flatten(obj, prefix="", out=None, depth=0):
    """把实例对象拍平成「路径 -> 标量」的 dict（嵌套最多 3 层）。"""
    if out is None:
        out = {}
    if not isinstance(obj, dict) or depth > 3:
        return out
    for k, v in obj.items():
        if str(k).lower() in _SKIP_KEYS:
            continue
        key = "%s.%s" % (prefix, k) if prefix else str(k)
        if isinstance(v, dict):
            flatten(v, key, out, depth + 1)
        elif isinstance(v, (list, tuple)):
            if len(v) == 1 and isinstance(v[0], dict):
                flatten(v[0], key, out, depth + 1)
            else:
                s = json.dumps(v, ensure_ascii=False)
                if len(s) <= 300:
                    out[key] = s
        else:
            out[key] = _scalar_text(v)
    return out


def instance_key(flat, raw):
    for k in ("instance_id", "instanceId", "id", "uuid", "ciId", "_id"):
        val = flat.get(k)
        if val not in (None, ""):
            return str(val)[:120]
    for k in list(flat.keys()):
        if k.lower().endswith("id") and flat[k] not in (None, ""):
            return str(flat[k])[:120]
    import hashlib
    return hashlib.md5(json.dumps(raw, ensure_ascii=False, sort_keys=True)
                       .encode("utf-8")).hexdigest()


_NAME_KEYS = ("name", "名称", "应用系统名称", "系统名称", "systemname",
              "appname", "appsystemname", "applicationname", "ciname",
              "instancename", "label", "title")
_CODE_KEYS = ("code", "编码", "编号", "系统编码", "no", "number", "bizcode",
              "systemcode", "appcode", "instancecode")


def _last_seg(key):
    return key.split(".")[-1]


def pick_key(rows, candidates, fuzzy_words):
    """从候选键里挑出「名称/编码」字段：先精确命中，再按包含关系模糊命中。"""
    stats = {}
    for r in rows:
        for k, v in r.items():
            if v in (None, ""):
                continue
            stats[_last_seg(k).lower()] = stats.get(_last_seg(k).lower(), 0) + 1
    full = {}
    for r in rows:
        for k, v in r.items():
            if v not in (None, ""):
                full[k] = full.get(k, 0) + 1

    def best(pred):
        hit = [k for k in full if pred(_last_seg(k).lower())]
        if not hit:
            return ""
        hit.sort(key=lambda k: (-full[k], len(k)))
        return hit[0]

    for cand in candidates:
        for k in full:
            if _last_seg(k).lower() == cand:
                return k
    for k in full:
        seg = _last_seg(k).lower()
        if any(w in seg for w in fuzzy_words):
            return best(lambda s: any(w in s for w in fuzzy_words))
    return ""


_LABELS = {
    "name": "名称", "code": "编码", "id": "实例ID", "uuid": "UUID",
    "createtime": "创建时间", "createdtime": "创建时间", "create_time": "创建时间",
    "updatetime": "更新时间", "modifiedtime": "更新时间", "status": "状态",
    "description": "描述", "remark": "备注", "owner": "负责人",
    "department": "所属部门", "org": "所属组织", "level": "级别",
    "ip": "IP", "ipaddress": "IP", "ostype": "操作系统", "env": "环境",
}


def label_of(key):
    seg = _last_seg(key)
    return _LABELS.get(seg.lower(), seg)


def build_columns(rows, name_key, code_key, limit=15):
    """按属性出现频次生成表格列（名称/编码优先）。"""
    counts = {}
    for r in rows:
        for k, v in r.items():
            if v not in (None, ""):
                counts[k] = counts.get(k, 0) + 1
    keys = []
    for k in (name_key, code_key):
        if k and k in counts and k not in keys:
            keys.append(k)
    rest = sorted([k for k in counts if k not in keys],
                  key=lambda k: (-counts[k], len(k), k))
    keys += rest
    return ([{"key": k, "label": label_of(k), "count": counts[k]}
             for k in keys[:limit]], len(keys))


def detect_keys(flats):
    """从拍平后的属性字典列表里识别「名称 / 编码」字段，返回 (name_key, code_key)。"""
    return (pick_key(flats, _NAME_KEYS, ("name", "名称", "系统")),
            pick_key(flats, _CODE_KEYS, ("code", "编码", "编号")))


def parse_instances(raw_rows):
    """把接口返回的实例列表解析成 [{instance_id, name, code, values}]。"""
    parsed, flats = [], []
    for raw in raw_rows:
        if not isinstance(raw, dict):
            continue
        flat = flatten(raw)
        flats.append((raw, flat))
    name_key, code_key = detect_keys([f for _, f in flats])
    for raw, flat in flats:
        parsed.append({
            "instance_id": instance_key(flat, raw),
            "name": str(flat.get(name_key) or "").strip()[:200],
            "code": str(flat.get(code_key) or "").strip()[:120],
            "values": flat,
            "name_key": name_key,
            "code_key": code_key,
        })
    return parsed, name_key, code_key


def fetch_app_systems(cfg):
    """分页拉取全部「应用系统」实例，返回 (instances, total, name_key, code_key)。"""
    token, msg = do_login(cfg)
    if not token:
        raise ItsmError(msg)
    model_id = (cfg.get("model_id") or "").strip() or DEFAULT_MODEL_ID

    rows, total, ok, err = _fetch_page(cfg, token, model_id, 1,
                                       _token_mode_cache["mode"] or TOKEN_MODES[0])
    if not ok and _token_mode_cache["mode"] is None:
        # 自动探测 token 传递方式
        for mode in TOKEN_MODES:
            rows, total, ok, err = _fetch_page(cfg, token, model_id, 1, mode)
            if ok:
                _token_mode_cache["mode"] = mode
                break
    if not ok:
        raise ItsmError("CMDB 接口调用失败（token 传递方式未识别）：%s" % err)

    all_rows = list(rows)
    page_num = 1
    while len(all_rows) < total and len(all_rows) < MAX_INSTANCES and rows:
        page_num += 1
        rows, _t, ok, err = _fetch_page(cfg, token, model_id, page_num,
                                        _token_mode_cache["mode"] or TOKEN_MODES[0])
        if not ok or not rows:
            break
        all_rows.extend(rows)

    instances, name_key, code_key = parse_instances(all_rows)
    return instances, total, name_key, code_key


# ---------------------------------------------------------------------------
# 连通性测试
# ---------------------------------------------------------------------------
def test_connection(cfg):
    """连通性测试：优先做真实登录（能验证地址/账号/密码是否正确）。

    未填账号密码时退化为「端口可达性」检测。返回 (ok, msg)。
    """
    scheme, host, port = normalize_address(cfg.get("address"))
    if not host:
        return False, "请填写正确的 ITSM 地址"
    timeout = int(cfg.get("timeout") or 10)
    login_port = int(cfg.get("login_port") or DEFAULT_LOGIN_PORT)

    if not cfg.get("username") or not cfg.get("password"):
        try:
            s = socket.create_connection((host, login_port), timeout=timeout)
            s.close()
        except Exception as exc:  # noqa: BLE001
            return False, "无法连接 %s:%s（%s）" % (host, login_port, exc)
        return True, ("端口 %s:%s 可达；未填写账号或密码，未做登录校验"
                      % (host, login_port))

    token, msg = do_login(cfg)
    if token:
        return True, "登录成功（%s:%s，已获取 token）" % (host, login_port)
    return False, msg


def collect_app_systems(cfg=None):
    """给同步脚本用的入口：拉取 + 落库，返回 (count, total, msg)。

    以「整表替换」方式落库：本轮拉到的实例 upsert，CMDB 已删除的本地记录清理。
    """
    from django.utils import timezone
    from .models import ItsmAppSystem

    cfg = cfg or get_config()
    obj = cfg.get("obj")
    if obj is None or not (obj.address or "").strip():
        raise ItsmError("尚未配置 ITSM 地址（系统设置 · ITSM 对接）")

    instances, total, name_key, code_key = fetch_app_systems(cfg)
    if total > 0 and not instances:
        raise ItsmError("CMDB 返回 %d 条但未解析出实例，已保留本地数据" % total)
    now = timezone.now()
    seen = set()
    added = updated = 0
    for item in instances:
        iid = item["instance_id"]
        if not iid or iid in seen:
            continue
        seen.add(iid)
        _, created = ItsmAppSystem.objects.update_or_create(
            instance_id=iid,
            defaults={
                "name": item["name"],
                "code": item["code"],
                "attributes": json.dumps(item["values"], ensure_ascii=False),
                "synced_at": now,
            })
        if created:
            added += 1
        else:
            updated += 1
    stale = ItsmAppSystem.objects.exclude(instance_id__in=seen) if seen else \
        ItsmAppSystem.objects.all()
    deleted = stale.count()
    stale.delete()

    msg = ("同步成功：共 %d 个应用系统（新增 %d，更新 %d，清理 %d），"
           "名称字段 %s / 编码字段 %s" % (len(seen), added, updated, deleted,
                                        name_key or "-", code_key or "-"))
    return len(seen), total, msg


# ---- 「统一备份属性」数据集（dataviewdev） ----
# 数据集标识来自控制台请求抓包（2026-10-13），若 ITSM 侧重建数据集需同步更新
BK_DATASET_ID = "444e8b0aca4642de969f4c2a64457acf"
BK_LIST_ID = "c76e72c589d64221acaa13633ebc0c88"
BK_FILES = ["application", "strategyname", "IP", "catalogue", "savetime",
            "frequency", "modeltype", "time", "deposit", "level",
            "applyworknumber", "cancelworknumber", "starttime", "endtime",
            "systemadmin"]
BK_LIMIT = 5000  # 单次拉取上限（当前 1600+ 条，留足余量）


def fetch_backup_records(cfg=None, token=None):
    """拉取「统一备份属性」数据集全量行，返回 (rows, total, msg)。

    接口: POST {api}/ops/dataviewdev/dataSet/queryData/one
    请求体结构来自控制台抓包，字段缺一不可（id/listId 错误时报"未查询到结果"）。
    """
    import urllib3
    urllib3.disable_warnings()

    cfg = cfg or get_config()
    obj = cfg.get("obj")
    if obj is None or not (obj.address or "").strip():
        raise ItsmError("尚未配置 ITSM 地址（系统设置 · ITSM 对接）")

    login_token = token
    if not login_token:
        login_token, msg = do_login(cfg)
        if not login_token:
            raise ItsmError("登录失败: %s" % msg)

    url = "%s://%s:%s/ops/dataviewdev/dataSet/queryData/one" % (
        _scheme(cfg), _host(cfg), cfg.get("api_port") or DEFAULT_API_PORT)
    body = {
        "mtListDefinitionSort": [],
        "paramValues": {
            "form_list_id": BK_LIST_ID,
            "application": "", "applyworknumber": "", "cancelworknumber": "",
            "IP": "", "strategyname": "",
        },
        "queryAllValues": {"keyword": "", "files": BK_FILES},
        "pageInfo": {"page": 1, "limit": BK_LIMIT},
        "id": BK_DATASET_ID,
        "listId": BK_LIST_ID,
    }
    headers = {"Content-Type": "application/json"}
    params = {}
    _apply_token("header-token", login_token, headers, params)
    resp = requests.post(url, json=body, headers=headers, params=params,
                         timeout=max(int(cfg.get("timeout") or 10), 60),
                         verify=False)
    try:
        out = resp.json()
    except ValueError:
        raise ItsmError("数据集接口返回非 JSON: HTTP %s %s" % (
            resp.status_code, resp.text[:120]))
    if out.get("errorCode") != 0:
        raise ItsmError("数据集接口错误: %s" % (out.get("message") or resp.text[:120]))
    rb = out.get("responseBody") or {}
    rows = rb.get("data") or []
    total = (rb.get("pageInfo") or {}).get("total") or len(rows)
    return rows, int(total), "查询成功"


def collect_backup_records(cfg=None):
    """给同步脚本用的入口：拉取 + 整表替换落库，返回 (count, total, msg)。"""
    from django.utils import timezone
    from .models import ItsmBackupRecord

    cfg = cfg or get_config()
    obj = cfg.get("obj")
    if obj is None or not (obj.address or "").strip():
        raise ItsmError("尚未配置 ITSM 地址（系统设置 · ITSM 对接）")

    rows, total, qmsg = fetch_backup_records(cfg)
    if total > 0 and not rows:
        raise ItsmError("接口汇报 %d 条但未解析出数据，已保留本地数据" % total)
    now = timezone.now()
    seen = set()
    for r in rows:
        uid = str(r.get("uuid") or "").strip()
        if not uid or uid in seen:
            continue
        seen.add(uid)
        ItsmBackupRecord.objects.update_or_create(
            uuid=uid,
            defaults={
                "application": str(r.get("application") or "")[:300],
                "level": str(r.get("level") or "")[:100],
                "ip": str(r.get("IP") or "")[:200],
                "catalogue": str(r.get("catalogue") or ""),
                "savetime": str(r.get("savetime") or "")[:100],
                "frequency": str(r.get("frequency") or "")[:100],
                "strategyname": str(r.get("strategyname") or "")[:500],
                "modeltype": str(r.get("modeltype") or "")[:100],
                "deposit": str(r.get("deposit") or "")[:200],
                "systemadmin": str(r.get("systemadmin") or "")[:200],
                "starttime": str(r.get("starttime") or "")[:50],
                "endtime": str(r.get("endtime") or "")[:50],
                "applyworknumber": str(r.get("applyworknumber") or "")[:200],
                "cancelworknumber": str(r.get("cancelworknumber") or "")[:200],
                "raw": json.dumps(r, ensure_ascii=False),
                "synced_at": now,
            })
    stale = ItsmBackupRecord.objects.exclude(uuid__in=seen) if seen else \
        ItsmBackupRecord.objects.all()
    deleted = stale.count()
    stale.delete()
    msg = "同步成功：共 %d 条备份属性（接口汇报 %d，清理 %d）" % (len(seen), total, deleted)
    return len(seen), total, msg
