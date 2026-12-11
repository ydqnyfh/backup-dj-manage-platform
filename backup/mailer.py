# -*- coding: utf-8 -*-
"""邮件服务器（SMTP）对接：配置读取、连接构建、测试与发信。

配置存于 `backup.models.MailServer`（全局单条记录），密码用 crypto 对称加密；
页面保存后会调用 apply_to_settings() 写入 Django settings.EMAIL_*，
使 django.core.mail.send_mail 等标准入口也能直接使用，
后续做「备份异常告警通知」时直接调用 send() 即可，不必关心配置来源。
"""
import re
from datetime import timedelta

from django.conf import settings
from django.core.mail import EmailMessage, get_connection
from django.utils import timezone

SECURITY_LABEL = {'none': '不加密', 'ssl': 'SSL/TLS', 'starttls': 'STARTTLS'}

DEFAULT_CONFIG = {
    'enabled': False,
    'host': '',
    'port': 25,
    'security': 'none',
    'username': '',
    'password': '',
    'from_email': '',
    'from_name': '统一备份管理系统',
    'recipients': '',
    'timeout': 10,
    'obj': None,
}


def get_config():
    """读取全局邮件配置（未配置时返回默认空配置）。"""
    from backup.models import MailServer

    obj = MailServer.objects.order_by('id').first()
    if obj is None:
        return dict(DEFAULT_CONFIG)
    cfg = dict(DEFAULT_CONFIG)
    cfg.update({
        'enabled': obj.enabled,
        'host': obj.host,
        'port': obj.port or 25,
        'security': obj.security or 'none',
        'username': obj.username,
        'password': obj.get_password(),
        'from_email': obj.from_email,
        'from_name': obj.from_name,
        'recipients': obj.recipients,
        'timeout': obj.timeout or 10,
        'obj': obj,
    })
    return cfg


def split_recipients(raw):
    """把收件人解析成地址列表；支持字符串（逗号/分号/空白分隔）与列表/元组入参。"""
    if isinstance(raw, (list, tuple, set)):
        items = []
        for one in raw:
            items.extend(split_recipients(one))
        return items
    return [x for x in re.split(r'[,;，；\s]+', str(raw or '')) if x]


def security_label(sec):
    return SECURITY_LABEL.get((sec or 'none').lower(), '不加密')


def sender(cfg):
    """From 头：有显示名时用「名称 <邮箱>」。"""
    addr = (cfg.get('from_email') or cfg.get('username') or '').strip()
    name = (cfg.get('from_name') or '').strip()
    if name and addr:
        return '%s <%s>' % (name, addr)
    return addr


def build_connection(cfg):
    """按配置构建 SMTP 连接（security: none | ssl | starttls）。"""
    sec = (cfg.get('security') or 'none').lower()
    return get_connection(
        backend='django.core.mail.backends.smtp.EmailBackend',
        host=(cfg.get('host') or '').strip(),
        port=int(cfg.get('port') or 25),
        username=(cfg.get('username') or '').strip(),
        password=cfg.get('password') or '',
        use_tls=(sec == 'starttls'),
        use_ssl=(sec == 'ssl'),
        timeout=int(cfg.get('timeout') or 10),
        fail_silently=False,
    )


def send(subject, body, to=None, cfg=None, html=False):
    """发送邮件，返回实际收件人列表；参数不合法或发送失败抛异常。"""
    cfg = cfg or get_config()
    to_list = split_recipients(to) if to else split_recipients(cfg.get('recipients'))
    if not to_list:
        raise ValueError('未配置收件人')
    if not (cfg.get('host') or '').strip():
        raise ValueError('未配置 SMTP 服务器地址')
    if not sender(cfg):
        raise ValueError('未配置发件人邮箱')

    msg = EmailMessage(subject, body, sender(cfg), to_list,
                       connection=build_connection(cfg))
    if html:
        msg.content_subtype = 'html'
    msg.send(fail_silently=False)
    return to_list


def test_send(cfg, to=None):
    """发送测试邮件，返回 (ok, msg)。"""
    to_list = split_recipients(to) if to else split_recipients(cfg.get('recipients'))
    if not to_list:
        return False, '请填写测试收件人'
    if not (cfg.get('host') or '').strip():
        return False, '请填写 SMTP 服务器地址'
    if not sender(cfg):
        return False, '请填写发件人邮箱（或认证账号）'

    now = (timezone.now() + timedelta(hours=8)).strftime('%Y-%m-%d %H:%M:%S')
    body = (
        '这是一封来自「统一备份管理系统」的测试邮件。\n\n'
        '发送时间：%s（北京时间）\n'
        'SMTP 服务器：%s:%s（%s）\n'
        '发件人：%s\n\n'
        '收到本邮件表示邮件服务器对接配置可用。\n'
    ) % (now, cfg.get('host'), cfg.get('port') or 25,
         security_label(cfg.get('security')), sender(cfg) or '-')
    try:
        send('【统一备份管理系统】邮件服务器测试', body, to_list, cfg)
    except Exception as exc:  # noqa: BLE001 - 对外统一文案
        return False, '发送失败：%s' % exc
    return True, '测试邮件已发送至 %s' % '、'.join(to_list)


def apply_to_settings(cfg=None):
    """把邮件配置写入 Django settings，供标准邮件入口使用。"""
    cfg = cfg or get_config()
    sec = (cfg.get('security') or 'none').lower()
    settings.EMAIL_BACKEND = 'django.core.mail.backends.smtp.EmailBackend'
    settings.EMAIL_HOST = (cfg.get('host') or '').strip()
    settings.EMAIL_PORT = int(cfg.get('port') or 25)
    settings.EMAIL_HOST_USER = (cfg.get('username') or '').strip()
    settings.EMAIL_HOST_PASSWORD = cfg.get('password') or ''
    settings.EMAIL_USE_TLS = (sec == 'starttls')
    settings.EMAIL_USE_SSL = (sec == 'ssl')
    settings.EMAIL_TIMEOUT = int(cfg.get('timeout') or 10)
    settings.DEFAULT_FROM_EMAIL = sender(cfg) or 'webmaster@localhost'
    return cfg
