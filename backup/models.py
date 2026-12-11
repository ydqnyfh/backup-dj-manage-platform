import json

from django.db import models
from django.utils import timezone

from .crypto import decrypt, encrypt


class DbackupPlatform(models.Model):
    """鼎甲备份平台对接配置（可同时对接多套平台）"""

    STATUS_CHOICES = [
        ('ok', '连接正常'),
        ('fail', '连接失败'),
        ('unknown', '未检测'),
    ]

    name = models.CharField('平台名称', max_length=100)
    base_url = models.CharField('接口地址', max_length=200, help_text='如 https://10.0.28.132')
    username = models.CharField('登录账号', max_length=100)
    password_enc = models.CharField('登录密码', max_length=500, blank=True, default='')
    verify_ssl = models.BooleanField('校验SSL证书', default=False)
    enabled = models.BooleanField('启用对接', default=True)
    is_default = models.BooleanField('默认平台', default=False,
                                     help_text='未指定平台时使用（如备份集文件浏览）')
    remark = models.CharField('备注', max_length=200, blank=True, default='')
    status = models.CharField('连接状态', max_length=20, choices=STATUS_CHOICES, default='unknown')
    status_msg = models.CharField('状态说明', max_length=300, blank=True, default='')
    last_check = models.DateTimeField('最近检测', null=True, blank=True)
    last_sync = models.DateTimeField('最近同步', null=True, blank=True)
    created_at = models.DateTimeField('创建时间', auto_now_add=True)

    class Meta:
        verbose_name = '鼎甲平台配置'
        verbose_name_plural = '鼎甲平台配置'
        ordering = ['-is_default', 'id']

    def __str__(self):
        return self.name

    # ---- 密码读写（加密存储） ----
    def set_password(self, raw):
        self.password_enc = encrypt(raw)

    def get_password(self):
        return decrypt(self.password_enc)

    def save(self, *args, **kwargs):
        # 保证全局只有一个默认平台
        if self.is_default:
            DbackupPlatform.objects.exclude(pk=self.pk).update(is_default=False)
        elif not DbackupPlatform.objects.exclude(pk=self.pk).filter(is_default=True).exists():
            self.is_default = True
        super().save(*args, **kwargs)

    def mark_check(self, ok, msg=''):
        self.status = 'ok' if ok else 'fail'
        self.status_msg = (msg or '')[:300]
        self.last_check = timezone.now()
        self.save(update_fields=['status', 'status_msg', 'last_check'])


class BackupPolicy(models.Model):
    """备份策略"""

    TYPE_CHOICES = [
        ('full', '全量备份'),
        ('incr', '增量备份'),
        ('diff', '差异备份'),
    ]
    STATUS_CHOICES = [
        ('running', '运行中'),
        ('completed', '已完成'),
        ('canceled', '已取消'),
        ('paused', '已暂停'),
        ('idle', '空闲'),
        ('disabled', '已禁用'),
        ('error', '错误'),
        ('not_scheduled', '未正常调度'),
    ]

    name = models.CharField('策略名称', max_length=100)
    app_system = models.CharField('应用系统', max_length=100, blank=True, default='')
    platform = models.ForeignKey(DbackupPlatform, verbose_name='所属平台', null=True, blank=True,
                                 on_delete=models.SET_NULL, related_name='policies')
    backup_type = models.CharField('备份类型', max_length=10, choices=TYPE_CHOICES, default='full')
    source = models.CharField('备份源', max_length=200)
    backup_dir = models.CharField('备份目录', max_length=2000, blank=True, default='')
    target = models.CharField('备份目标', max_length=200)
    schedule = models.CharField('执行计划', max_length=100)
    retention = models.CharField('保留期限', max_length=50)
    status = models.CharField('状态', max_length=20, choices=STATUS_CHOICES, default='idle')
    last_run = models.DateTimeField('最近执行时间', null=True, blank=True)
    creation_time = models.DateTimeField('平台创建时间', null=True, blank=True)
    job_uuid = models.CharField('平台作业UUID', max_length=64, blank=True, default='', db_index=True)
    resource_uuid = models.CharField('平台资源UUID', max_length=64, blank=True, default='')
    created_at = models.DateTimeField('创建时间', auto_now_add=True)

    class Meta:
        verbose_name = '备份策略'
        verbose_name_plural = '备份策略'
        ordering = ['-created_at']

    def __str__(self):
        return self.name


class BackupJobRun(models.Model):
    """备份任务执行历史（近 30 条）"""

    policy = models.ForeignKey(BackupPolicy, on_delete=models.CASCADE, related_name='runs')
    run_id = models.BigIntegerField('平台记录ID', default=0)
    state = models.CharField('执行结果', max_length=20, blank=True, default='')
    subtype = models.CharField('备份类型', max_length=20, blank=True, default='full')
    start_time = models.DateTimeField('开始时间', null=True, blank=True)
    end_time = models.DateTimeField('结束时间', null=True, blank=True)
    duration = models.IntegerField('耗时(秒)', default=0)
    source_size = models.BigIntegerField('数据量(字节)', default=0)
    backup_set_size = models.BigIntegerField('备份集大小(字节)', default=0)
    storage_size = models.BigIntegerField('占用存储(字节)', default=0)
    file_count = models.IntegerField('文件数', default=0)
    pool_name = models.CharField('存储池', max_length=100, blank=True, default='')

    class Meta:
        verbose_name = '备份执行记录'
        verbose_name_plural = '备份执行记录'
        ordering = ['-start_time', '-run_id']

    def __str__(self):
        return '{} @ {}'.format(self.policy_id, self.start_time)


class BackupSet(models.Model):
    """备份集"""

    policy = models.ForeignKey(BackupPolicy, on_delete=models.CASCADE, related_name='sets')
    set_uuid = models.CharField('备份集UUID', max_length=64, blank=True, default='')
    name = models.CharField('备份集名称', max_length=200, blank=True, default='')
    backup_type = models.CharField('类型', max_length=20, blank=True, default='full')
    start_time = models.DateTimeField('备份开始时间', null=True, blank=True)
    end_time = models.DateTimeField('备份结束时间', null=True, blank=True)
    source_size = models.BigIntegerField('原始大小(字节)', default=0)
    size = models.BigIntegerField('备份集大小(字节)', default=0)
    storage_size = models.BigIntegerField('占用存储(字节)', default=0)
    pool_name = models.CharField('存储池', max_length=100, blank=True, default='')

    class Meta:
        verbose_name = '备份集'
        verbose_name_plural = '备份集'
        ordering = ['-start_time', '-id']

    def __str__(self):
        return self.name or self.set_uuid


class DbackupAlert(models.Model):
    """鼎甲平台告警/事件（从 /d2/r/v2/alerts 同步）"""

    LEVEL_CHOICES = [
        ('DEBUG', '调试'),
        ('INFO', '消息'),
        ('WARNING', '警告'),
        ('ERROR', '错误'),
        ('CRITICAL', '紧急'),
        ('EMERGENCY', '致命'),
    ]

    platform = models.ForeignKey(DbackupPlatform, verbose_name='所属平台', null=True, blank=True,
                                 on_delete=models.CASCADE, related_name='alerts')
    alert_uuid = models.CharField('告警UUID', max_length=64, default='', db_index=True)
    alert_id = models.BigIntegerField('平台告警ID', default=0)
    created_on = models.DateTimeField('发生时间', null=True, blank=True)
    level = models.CharField('级别', max_length=20, default='INFO')
    facility = models.CharField('设施', max_length=32, blank=True, default='')
    module = models.CharField('模块', max_length=32, blank=True, default='')
    message_type = models.CharField('消息类别', max_length=32, blank=True, default='')
    error_code = models.CharField('错误码', max_length=32, blank=True, default='')
    message = models.CharField('告警内容', max_length=500, blank=True, default='')
    source = models.CharField('来源', max_length=100, blank=True, default='')
    host_uuid = models.CharField('主机UUID', max_length=64, blank=True, default='')
    host_name = models.CharField('主机', max_length=100, blank=True, default='')
    job_uuid = models.CharField('作业UUID', max_length=64, blank=True, default='')
    job_name = models.CharField('作业名称', max_length=200, blank=True, default='')
    synced_at = models.DateTimeField('同步时间', auto_now=True)

    class Meta:
        verbose_name = '平台告警'
        verbose_name_plural = '平台告警'
        ordering = ['-created_on', '-alert_id']
        indexes = [models.Index(fields=['platform', 'alert_uuid'])]

    def __str__(self):
        return '[%s] %s' % (self.level, self.message[:50])


class MailServer(models.Model):
    """邮件服务器（SMTP）对接配置（全局单条）"""

    SECURITY_CHOICES = [
        ('none', '不加密'),
        ('ssl', 'SSL/TLS'),
        ('starttls', 'STARTTLS'),
    ]
    STATUS_CHOICES = [
        ('ok', '发送正常'),
        ('fail', '发送失败'),
        ('unknown', '未检测'),
    ]

    enabled = models.BooleanField('启用发信', default=False,
                                 help_text='启用后系统通知（如备份异常告警）才会发邮件')
    host = models.CharField('SMTP服务器', max_length=200, blank=True, default='',
                            help_text='如 smtp.exmail.qq.com / 10.0.28.x')
    port = models.IntegerField('端口', default=25, help_text='常见 25 / 465(SSL) / 587(STARTTLS)')
    security = models.CharField('加密方式', max_length=10, choices=SECURITY_CHOICES, default='none')
    username = models.CharField('认证账号', max_length=200, blank=True, default='')
    password_enc = models.CharField('认证密码', max_length=500, blank=True, default='')
    from_email = models.CharField('发件人邮箱', max_length=200, blank=True, default='',
                                  help_text='留空则使用认证账号')
    from_name = models.CharField('发件人名称', max_length=100, blank=True, default='统一备份管理系统')
    recipients = models.CharField('默认收件人', max_length=500, blank=True, default='',
                                  help_text='多个用逗号分隔')
    timeout = models.IntegerField('超时(秒)', default=10)
    status = models.CharField('最近测试结果', max_length=20, choices=STATUS_CHOICES, default='unknown')
    status_msg = models.CharField('结果说明', max_length=300, blank=True, default='')
    last_test = models.DateTimeField('最近测试', null=True, blank=True)
    updated_at = models.DateTimeField('更新时间', auto_now=True)
    created_at = models.DateTimeField('创建时间', auto_now_add=True)

    class Meta:
        verbose_name = '邮件服务器配置'
        verbose_name_plural = '邮件服务器配置'
        ordering = ['id']

    def __str__(self):
        return '%s:%s' % (self.host or '-', self.port or '-')

    # ---- 密码读写（加密存储） ----
    def set_password(self, raw):
        self.password_enc = encrypt(raw)

    def get_password(self):
        return decrypt(self.password_enc)

    def mark_test(self, ok, msg=''):
        self.status = 'ok' if ok else 'fail'
        self.status_msg = (msg or '')[:300]
        self.last_test = timezone.now()
        self.save(update_fields=['status', 'status_msg', 'last_test', 'updated_at'])


class ExternalDatabase(models.Model):
    """外部数据库实例对接配置（全局单条）"""

    DB_TYPE_CHOICES = [
        ('mysql', 'MySQL'),
        ('postgresql', 'PostgreSQL'),
        ('sqlserver', 'SQL Server'),
        ('oracle', 'Oracle'),
    ]
    STATUS_CHOICES = [
        ('ok', '连接正常'),
        ('fail', '连接失败'),
        ('unknown', '未检测'),
    ]

    db_type = models.CharField('数据库类型', max_length=20, choices=DB_TYPE_CHOICES, default='mysql')
    host = models.CharField('主机地址', max_length=200, blank=True, default='')
    port = models.IntegerField('端口', default=3306)
    database = models.CharField('数据库名', max_length=100, blank=True, default='')
    username = models.CharField('登录账号', max_length=100, blank=True, default='')
    password_enc = models.CharField('登录密码', max_length=500, blank=True, default='')
    timeout = models.IntegerField('超时(秒)', default=10)
    enabled = models.BooleanField('启用对接', default=False,
                                  help_text='启用后系统使用该外部数据库实例')
    remark = models.CharField('备注', max_length=200, blank=True, default='')
    status = models.CharField('连接状态', max_length=20, choices=STATUS_CHOICES, default='unknown')
    status_msg = models.CharField('状态说明', max_length=300, blank=True, default='')
    last_test = models.DateTimeField('最近测试', null=True, blank=True)
    updated_at = models.DateTimeField('更新时间', auto_now=True)

    class Meta:
        verbose_name = '外部数据库配置'
        verbose_name_plural = '外部数据库配置'
        ordering = ['id']

    def __str__(self):
        return '{}@{}:{}/{}'.format(self.username or '-', self.host or '-',
                                    self.port, self.database or '-')

    # ---- 密码读写（加密存储） ----
    def set_password(self, raw):
        self.password_enc = encrypt(raw)

    def get_password(self):
        return decrypt(self.password_enc)

    def mark_test(self, ok, msg=''):
        self.status = 'ok' if ok else 'fail'
        self.status_msg = (msg or '')[:300]
        self.last_test = timezone.now()
        self.save(update_fields=['status', 'status_msg', 'last_test', 'updated_at'])


class ItsmConfig(models.Model):
    """ITSM 系统（itsm-云管平台）对接配置（全局单条）"""

    STATUS_CHOICES = [
        ('ok', '连接正常'),
        ('fail', '连接失败'),
        ('unknown', '未检测'),
    ]

    address = models.CharField('ITSM 地址', max_length=200, blank=True, default='',
                               help_text='IP 或域名，如 10.0.2.164（端口在高级参数中单独配置）')
    username = models.CharField('认证账号', max_length=100, blank=True, default='')
    password_enc = models.CharField('认证密码', max_length=500, blank=True, default='')
    timeout = models.IntegerField('超时(秒)', default=10)
    # ---- CMDB 接口参数（默认值即可，无需修改） ----
    login_port = models.IntegerField('登录接口端口', default=8085)
    api_port = models.IntegerField('CMDB 接口端口', default=8080)
    model_id = models.CharField('CMDB 应用系统模型 ID', max_length=100,
                                default='de6f345db9444809a1b911c4a2921449')
    # ---- 应用系统同步结果 ----
    app_count = models.IntegerField('应用系统条数', default=0)
    app_synced_at = models.DateTimeField('应用系统同步时间', null=True, blank=True)
    app_sync_msg = models.CharField('应用系统同步说明', max_length=300, blank=True, default='')
    # ---- 统一备份属性（dataview 数据集）同步结果 ----
    bk_count = models.IntegerField('备份属性条数', default=0)
    bk_synced_at = models.DateTimeField('备份属性同步时间', null=True, blank=True)
    bk_sync_msg = models.CharField('备份属性同步说明', max_length=300, blank=True, default='')
    status = models.CharField('连接状态', max_length=20, choices=STATUS_CHOICES, default='unknown')
    status_msg = models.CharField('状态说明', max_length=300, blank=True, default='')
    last_test = models.DateTimeField('最近测试', null=True, blank=True)
    updated_at = models.DateTimeField('更新时间', auto_now=True)
    created_at = models.DateTimeField('创建时间', auto_now_add=True)

    class Meta:
        verbose_name = 'ITSM 对接配置'
        verbose_name_plural = 'ITSM 对接配置'
        ordering = ['id']

    def __str__(self):
        return '%s@%s' % (self.username or '-', self.address or '-')

    # ---- 密码读写（加密存储） ----
    def set_password(self, raw):
        self.password_enc = encrypt(raw)

    def get_password(self):
        return decrypt(self.password_enc)

    def mark_test(self, ok, msg=''):
        self.status = 'ok' if ok else 'fail'
        self.status_msg = (msg or '')[:300]
        self.last_test = timezone.now()
        self.save(update_fields=['status', 'status_msg', 'last_test', 'updated_at'])

    def mark_app_sync(self, ok, msg='', count=None):
        """记录一次「应用系统」同步的结果。"""
        self.app_sync_msg = (msg or '')[:300]
        if ok:
            self.app_synced_at = timezone.now()
            if count is not None:
                self.app_count = count
        self.save(update_fields=['app_sync_msg', 'app_synced_at', 'app_count', 'updated_at'])

    def mark_bk_sync(self, ok, msg='', count=None):
        """记录一次「统一备份属性」同步的结果。"""
        self.bk_sync_msg = (msg or '')[:300]
        if ok:
            self.bk_synced_at = timezone.now()
            if count is not None:
                self.bk_count = count
        self.save(update_fields=['bk_sync_msg', 'bk_synced_at', 'bk_count', 'updated_at'])


class ItsmAppSystem(models.Model):
    """ITSM CMDB 的「应用系统」实例（每天从 CMDB 同步一次）。

    字段结构由 CMDB 模型决定，这里只落「实例ID + 识别出的名称/编码 + 全部标量属性(JSON)」，
    表格列在接口层按实际属性动态生成，CMDB 侧加字段无需改代码。
    """

    instance_id = models.CharField('实例ID', max_length=120, unique=True)
    name = models.CharField('应用系统名称', max_length=200, blank=True, default='')
    code = models.CharField('编码', max_length=120, blank=True, default='')
    attributes = models.TextField('全部属性(JSON)', blank=True, default='')
    synced_at = models.DateTimeField('同步时间', null=True, blank=True)
    created_at = models.DateTimeField('首次入库', auto_now_add=True)

    class Meta:
        verbose_name = 'ITSM 应用系统'
        verbose_name_plural = 'ITSM 应用系统'
        ordering = ['name', 'id']

    def __str__(self):
        return self.name or self.instance_id

    def attrs(self):
        """解析属性 JSON，失败返回空 dict。"""
        try:
            data = json.loads(self.attributes or '{}')
        except (TypeError, ValueError):
            return {}
        return data if isinstance(data, dict) else {}


class InspectionReport(models.Model):
    """每日巡检报告（按《鼎甲备份系统每日巡检方案》四大类指标生成，每天一份）。

    报告为整体快照：覆盖全部启用平台，四大类明细整体存进 payload(JSON)，
    便于日后页面展示、邮件通知与历史追溯。同一天重复生成则覆盖当日记录。
    """

    LEVEL_CHOICES = [
        ('ok', '整体正常'),
        ('warn', '需要关注'),
        ('fail', '存在异常'),
        ('unknown', '未采集'),
    ]

    report_date = models.DateField('巡检日期', unique=True, db_index=True,
                                   help_text='北京时间日期，每天一份')
    level = models.CharField('巡检结论', max_length=10, choices=LEVEL_CHOICES, default='ok')
    summary = models.CharField('巡检摘要', max_length=500, blank=True, default='')
    payload = models.TextField('巡检明细(JSON)', blank=True, default='')
    source = models.CharField('生成方式', max_length=10, default='cron',
                              help_text='cron=定时生成 / manual=页面手动生成')
    cost_seconds = models.FloatField('采集耗时(秒)', default=0)
    generated_at = models.DateTimeField('生成时间', default=timezone.now)
    mail_status = models.CharField('邮件状态', max_length=200, blank=True, default='')
    mail_sent_at = models.DateTimeField('邮件发送时间', null=True, blank=True)

    class Meta:
        verbose_name = '每日巡检报告'
        verbose_name_plural = '每日巡检报告'
        ordering = ['-report_date']

    def __str__(self):
        return '%s %s' % (self.report_date, self.level)


class ItsmBackupRecord(models.Model):
    """ITSM「统一备份属性」数据集记录（dataviewdev/queryData/one，每天同步一次）。

    每行代表一条备份目录登记：某应用系统的某 IP 上某目录按某策略备份、
    保存多久、存放在哪个数据中心。
    """

    uuid = models.CharField('数据UUID', max_length=64, unique=True)
    application = models.CharField('应用系统', max_length=300, blank=True, default='')
    level = models.CharField('业务等级', max_length=100, blank=True, default='')
    ip = models.CharField('IP 地址', max_length=200, blank=True, default='')
    catalogue = models.TextField('备份目录', blank=True, default='')
    savetime = models.CharField('保存时间', max_length=100, blank=True, default='')
    frequency = models.CharField('备份频率', max_length=100, blank=True, default='')
    strategyname = models.CharField('策略名称', max_length=500, blank=True, default='')
    modeltype = models.CharField('模型类型', max_length=100, blank=True, default='')
    deposit = models.CharField('存放地', max_length=200, blank=True, default='')
    systemadmin = models.CharField('系统管理员', max_length=200, blank=True, default='')
    starttime = models.CharField('起始时间', max_length=50, blank=True, default='')
    endtime = models.CharField('结束时间', max_length=50, blank=True, default='')
    applyworknumber = models.CharField('申请工单号', max_length=200, blank=True, default='')
    cancelworknumber = models.CharField('取消工单号', max_length=200, blank=True, default='')
    raw = models.TextField('原始JSON', blank=True, default='')
    synced_at = models.DateTimeField('同步时间', null=True, blank=True)
    created_at = models.DateTimeField('首次入库', auto_now_add=True)

    class Meta:
        verbose_name = 'ITSM 备份属性'
        verbose_name_plural = 'ITSM 备份属性'
        ordering = ['application', 'ip', 'catalogue', 'id']

    def __str__(self):
        return '%s %s %s' % (self.application or '-', self.ip or '-', self.catalogue or '-')


class StorageServerOOB(models.Model):
    """存储服务器带外管理信息（本系统登记，鼎甲平台没有此类数据）。

    按 (platform_id, server_uuid) 对应磁盘资源页的存储服务器行；
    同步任务不写入本表，登记数据不会被覆盖。
    """

    platform_id = models.BigIntegerField('所属平台ID')
    server_uuid = models.CharField('服务器UUID', max_length=64)
    server_name = models.CharField('服务器名称', max_length=200, blank=True, default='')
    oob_address = models.CharField('带外地址', max_length=200, blank=True, default='')
    oob_username = models.CharField('带外用户名', max_length=100, blank=True, default='')
    oob_password = models.CharField('带外密码', max_length=200, blank=True, default='')
    updated_at = models.DateTimeField('更新时间', auto_now=True)
    created_at = models.DateTimeField('首次登记', auto_now_add=True)
    checked_at = models.DateTimeField('最近带外巡检时间', null=True, blank=True)
    check_state = models.CharField('最近带外巡检结论', max_length=20, blank=True, default='')
    check_detail = models.TextField('最近带外巡检明细JSON', blank=True, default='')

    class Meta:
        verbose_name = '存储服务器带外信息'
        verbose_name_plural = '存储服务器带外信息'
        unique_together = ('platform_id', 'server_uuid')
        ordering = ['platform_id', 'server_name', 'id']

    def __str__(self):
        return '%s(oob:%s)' % (self.server_name or self.server_uuid, self.oob_address or '-')
