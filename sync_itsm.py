#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""同步 ITSM CMDB 的「应用系统」实例到 tybf 库（每天一次，由 root crontab 调用）。

用法:
    python3 sync_itsm.py            # 用「系统设置 · ITSM 对接」里保存的配置同步
    python3 sync_itsm.py --check    # 只做登录/连通性检查，不落库

流程: 登录 ITSM 获取 token -> 按 modelId 分页拉取全部实例
      -> 按 instance_id upsert（并清理 CMDB 已删除的本地记录）。
"""
import os
import sys
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "TYBF.settings")
import django  # noqa: E402

try:
    django.setup()
except Exception as _exc:  # pragma: no cover
    print("Django 初始化失败:", _exc)


def log(*msg):
    print(datetime.now().strftime("[%Y-%m-%d %H:%M:%S]"), "ITSM:",
          " ".join(str(m) for m in msg), flush=True)


def main():
    from backup.itsm import collect_app_systems, collect_backup_records, get_config, test_connection
    from backup.models import ItsmAppSystem, ItsmBackupRecord

    check_only = "--check" in sys.argv[1:]

    cfg = get_config()
    obj = cfg.get("obj")
    if obj is None or not (obj.address or "").strip():
        log("未配置 ITSM 地址，跳过同步（请到「系统设置 · ITSM 对接」填写）")
        return

    log("ITSM 地址:", obj.address, "| 账号:", obj.username or "-",
        "| 模型:", cfg.get("model_id"))

    if check_only:
        ok, msg = test_connection(cfg)
        log(("连通性检查通过: " if ok else "连通性检查失败: ") + msg)
        return

    # 1) CMDB 应用系统
    try:
        count, total, msg = collect_app_systems(cfg)
        obj.mark_app_sync(True, msg, count)
        log(msg, "| 接口汇报总数:", total)
        log("库中应用系统总数:", ItsmAppSystem.objects.count(), "条")
    except Exception as exc:  # noqa: BLE001 - 同步失败只记账，不让 cron 报错刷屏
        log("应用系统同步失败:", exc)
        obj.mark_app_sync(False, str(exc)[:280])

    # 2) 统一备份属性（dataview 数据集）
    try:
        count, total, msg = collect_backup_records(cfg)
        obj.mark_bk_sync(True, msg, count)
        log(msg)
        log("库中备份属性总数:", ItsmBackupRecord.objects.count(), "条")
    except Exception as exc:  # noqa: BLE001
        log("备份属性同步失败:", exc)
        obj.mark_bk_sync(False, str(exc)[:280])


if __name__ == "__main__":
    main()
