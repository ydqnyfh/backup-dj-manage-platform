# -*- coding: utf-8 -*-
"""把原内置的鼎甲平台配置落库，并关联已有策略。"""
import os
import sys

sys.path.insert(0, "/root/TYBF")
os.environ.setdefault("DJANGO_SETTINGS_MODULE", "TYBF.settings")
import django  # noqa: E402

django.setup()

from backup.models import BackupPolicy, DbackupPlatform  # noqa: E402

NAME = "鼎甲备份平台(10.0.28.132)"
p = DbackupPlatform.objects.filter(base_url="https://10.0.28.132").first()
if p is None:
    p = DbackupPlatform(name=NAME, base_url="https://10.0.28.132",
                        username="admin", verify_ssl=False, enabled=True,
                        is_default=True, remark="原系统内置对接配置")
    p.set_password(os.environ.get("DBK_PASSWORD", ""))
    p.save()
    print("已创建平台配置:", p.id, p.name)
else:
    print("平台配置已存在:", p.id, p.name)

n = BackupPolicy.objects.filter(platform__isnull=True).update(platform=p)
print("已关联策略:", n, "条")
print("平台数:", DbackupPlatform.objects.count(), "| 策略数:", BackupPolicy.objects.count())
print("密码可解密:", bool(p.get_password()))
