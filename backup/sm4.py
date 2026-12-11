# -*- coding: utf-8 -*-
"""SM4 加解密（纯 Python 实现，无第三方依赖）。

用途：ITSM（K-UniOps / smim-uniops）的 `/permission/user/login` 要求
password 字段为「SM4 加密后再 base64」的密文，本模块复刻其前端实现。

算法参数与前端完全一致（2026-10-12 从 ITSM 前端 JS 抽出并逐字节比对）：
  * 标准 SM4（S 盒 / FK / CK 均为国标取值），ECB 单分组
  * 密钥 = encryptKey（由环境变量 ITSM_ENCRYPT_KEY 注入）的 UTF-8 字节，不足 16 字节补 0x00
  * 明文按 **15 个字符**一组切分，每组 UTF-8 编码后补 0x00 至 16 字节，SM4 加密
  * 每组结果转成 16 个 0-255 的整数数组；多组时外层再套一层数组
  * 最后 JSON 序列化（无空格）再 base64（等价前端 `btoa(JSON.stringify(...))`）
"""
import base64
import json
import os

SBOX = (
    0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
    0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
    0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
    0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
    0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
    0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
    0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
    0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
    0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
    0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
    0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
    0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
    0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
    0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
    0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48,
)

FK = (0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc)

CK = (
    0x70e15, 0x1c232a31, 0x383f464d, 0x545b6269, 0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9, 0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249, 0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
    0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229, 0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299, 0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209, 0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279,
)

DEFAULT_KEY = os.environ.get("ITSM_ENCRYPT_KEY", "")  # ITSM 系统配置 encryptKey，必须通过环境变量注入
CHUNK_CHARS = 15              # 前端每 15 个字符一组


def _rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xffffffff


def _sbox32(x):
    return ((SBOX[(x >> 24) & 0xff] << 24) | (SBOX[(x >> 16) & 0xff] << 16)
            | (SBOX[(x >> 8) & 0xff] << 8) | SBOX[x & 0xff]) & 0xffffffff


def _t(x):
    """轮函数 T（加密用）。"""
    b = _sbox32(x)
    return (b ^ _rotl(b, 2) ^ _rotl(b, 10) ^ _rotl(b, 18) ^ _rotl(b, 24)) & 0xffffffff


def _t_key(x):
    """轮函数 T'（密钥扩展用）。"""
    b = _sbox32(x)
    return (b ^ _rotl(b, 13) ^ _rotl(b, 23)) & 0xffffffff


def expand_key(key16):
    """16 字节密钥 -> 32 个轮密钥。"""
    k = [int.from_bytes(key16[i * 4:i * 4 + 4], "big") ^ FK[i] for i in range(4)]
    rk = []
    for i in range(32):
        t = (k[i] ^ _t_key(k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ CK[i])) & 0xffffffff
        rk.append(t)
        k.append(t)
    return rk


def encrypt_block(rk, block16):
    """单分组加密（16 字节进、16 字节出，大端）。"""
    x = [int.from_bytes(block16[i * 4:i * 4 + 4], "big") for i in range(4)]
    for i in range(32):
        x.append((x[i] ^ _t(x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rk[i])) & 0xffffffff)
    return b"".join(w.to_bytes(4, "big") for w in (x[35], x[34], x[33], x[32]))


def _key_bytes(key):
    raw = (key or DEFAULT_KEY).encode("utf-8")[:16]
    return raw + b"\x00" * (16 - len(raw))


def encrypt_password(plain, key=DEFAULT_KEY):
    """复刻 ITSM 前端：密码 -> base64(JSON(SM4 密文分组))。"""
    rk = expand_key(_key_bytes(key))
    text = str(plain)
    blocks = []
    for start in range(0, len(text) + 1, CHUNK_CHARS):
        chunk = text[start:start + CHUNK_CHARS]
        if not chunk:
            continue
        data = chunk.encode("utf-8")[:16]
        data = data + b"\x00" * (16 - len(data))
        blocks.append(list(encrypt_block(rk, data)))
    payload = blocks if len(blocks) > 1 else (blocks[0] if blocks else [])
    inner = json.dumps(payload, separators=(",", ":"))
    return base64.b64encode(inner.encode("utf-8")).decode("ascii")


def decrypt_block(rk, block16):
    """单分组解密：SM4 解密 = 轮函数不变、轮密钥逆序。"""
    return encrypt_block(list(reversed(rk)), block16)


def decrypt_password(cipher_b64, key=DEFAULT_KEY):
    """复刻 ITSM 前端的密文 -> 明文（裁掉尾部 0x00 补位）。

    入参是 `base64(JSON(SM4 密文分组))`，即 `encrypt_password` 的产物。
    格式不合法时抛 ValueError（错误信息可直接展示）。
    """
    try:
        raw = base64.b64decode(str(cipher_b64 or ""), validate=True)
    except Exception as exc:                             # noqa: BLE001
        raise ValueError("不是合法的 base64 串") from exc
    try:
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:                             # noqa: BLE001
        raise ValueError("base64 解出后不是 JSON 块数组") from exc

    def is_block(b):
        return (isinstance(b, list) and len(b) == 16
                and all(isinstance(x, int) and 0 <= x <= 255 for x in b))

    if is_block(data):
        blocks = [data]                                  # 单分组：明文 <= 15 字符
    elif isinstance(data, list) and data and all(is_block(b) for b in data):
        blocks = data
    else:
        raise ValueError("块结构不是 16 个 0-255 整数")

    rk = expand_key(_key_bytes(key))
    # ★ 必须「逐块」裁掉尾部 0x00：明码按 15 字符分块、每块补 0x00 至 16 字节，
    #   所以除最后一块外，补位 0x00 会落在明文中间（如 16 位口令会解出 "…5\x006"）。
    parts = [decrypt_block(rk, bytes(b)).rstrip(b"\x00") for b in blocks]
    return b"".join(parts).decode("utf-8", "replace")


def self_test():
    """标准 SM4 国标测试向量：key=plaintext=0123456789abcdeffedcba9876543210。"""
    key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    want = bytes.fromhex("681edf34d206965e86b3e94f536e4246")
    got = encrypt_block(expand_key(key), key)
    return got == want, got.hex()
