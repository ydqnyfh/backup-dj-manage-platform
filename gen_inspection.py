#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""生成当日「每日巡检报告」（容器内执行，由 root crontab 每天 07:00 调用）。

按《鼎甲备份系统每日巡检方案》采集四大类共 24 项指标并落库：
    平台软件健康度 / 硬件健康度 / 作业执行成功情况 / 平台告警
同一天重复执行会覆盖当日报告。

用法:
    python3 gen_inspection.py           # 生成并落库当日报告
    python3 gen_inspection.py --dry     # 只采集打印，不落库

注意：邮件为手动触发（页面「发送邮件」按钮），本脚本只生成报告、不自动发信。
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
    print(datetime.now().strftime("[%Y-%m-%d %H:%M:%S]"), "巡检:",
          " ".join(str(m) for m in msg), flush=True)


def main():
    from backup.inspection import build_daily_report, generate_and_save

    dry = "--dry" in sys.argv[1:]

    if dry:
        log("开始采集（dry-run，不落库）...")
        data = build_daily_report()
        counts = data["counts"]
        log("结论 %s(%s) | 异常 %d / 关注 %d / 正常 %d / 未采集 %d"
            % (data["level"], data["level_text"], counts.get("fail", 0),
               counts.get("warn", 0), counts.get("ok", 0), counts.get("unknown", 0)))
        for cat in data["categories"]:
            log("  [%s] %s" % (cat["level"], cat["name"]))
            for it in cat["items"]:
                log("      - [%s] %s：%s" % (it["level"], it["name"], it["value"]))
        return 0

    log("开始生成每日巡检报告...")
    obj, data = generate_and_save(source="cron")
    counts = data["counts"]
    log("完成：%s 结论 %s(%s) | 异常 %d / 关注 %d / 正常 %d | 耗时 %.1fs"
        % (obj.report_date, obj.level, data["level_text"], counts.get("fail", 0),
           counts.get("warn", 0), counts.get("ok", 0), obj.cost_seconds))
    if obj.level in ("fail", "warn"):
        bad = [c["name"] for c in data["categories"] if c["level"] in ("fail", "warn")]
        log("需关注分类：%s" % "、".join(bad))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        log("执行失败：%s" % exc)
        sys.exit(1)
