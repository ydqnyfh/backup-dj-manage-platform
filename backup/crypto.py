# -*- coding: utf-8 -*-
"""平台账号密码的对称加解密。

密钥由 Django SECRET_KEY 派生，避免明文落库；泄露 db 文件时无法直接读出密码。
"""
import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings

_PREFIX = "tybf-pwd::"


def _fernet():
    digest = hashlib.sha256((_PREFIX + str(settings.SECRET_KEY)).encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt(plain):
    """明文 -> 密文（空值返回空串）。"""
    if not plain:
        return ""
    return _fernet().encrypt(str(plain).encode("utf-8")).decode("ascii")


def decrypt(token):
    """密文 -> 明文；无法解密（密钥变更/脏数据）返回空串。"""
    if not token:
        return ""
    try:
        return _fernet().decrypt(str(token).encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError, TypeError):
        return ""
