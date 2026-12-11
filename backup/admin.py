from django.contrib import admin

from .models import (BackupJobRun, BackupPolicy, BackupSet, DbackupPlatform,
                     ExternalDatabase, MailServer)


@admin.register(DbackupPlatform)
class DbackupPlatformAdmin(admin.ModelAdmin):
    list_display = ('name', 'base_url', 'username', 'enabled', 'is_default',
                    'status', 'last_check', 'last_sync')
    list_filter = ('enabled', 'is_default', 'status')
    search_fields = ('name', 'base_url', 'username')
    fields = ('name', 'base_url', 'username', 'password_enc', 'verify_ssl',
              'enabled', 'is_default', 'remark', 'status', 'status_msg',
              'last_check', 'last_sync')


@admin.register(BackupPolicy)
class BackupPolicyAdmin(admin.ModelAdmin):
    list_display = ('name', 'platform', 'backup_type', 'source', 'backup_dir', 'target', 'schedule', 'retention', 'status', 'last_run')
    search_fields = ('name', 'source', 'backup_dir', 'target')
    list_filter = ('status', 'backup_type', 'platform')


@admin.register(BackupJobRun)
class BackupJobRunAdmin(admin.ModelAdmin):
    list_display = ('policy', 'start_time', 'state', 'subtype', 'duration', 'source_size', 'file_count')
    list_filter = ('state', 'subtype')
    search_fields = ('policy__name',)


@admin.register(BackupSet)
class BackupSetAdmin(admin.ModelAdmin):
    list_display = ('policy', 'name', 'backup_type', 'start_time', 'source_size', 'size', 'pool_name')
    list_filter = ('backup_type',)
    search_fields = ('policy__name', 'name', 'set_uuid')


@admin.register(MailServer)
class MailServerAdmin(admin.ModelAdmin):
    list_display = ('host', 'port', 'security', 'username', 'from_email',
                    'enabled', 'status', 'last_test', 'updated_at')
    list_filter = ('enabled', 'security', 'status')
    search_fields = ('host', 'username', 'from_email', 'recipients')
    fields = ('enabled', 'host', 'port', 'security', 'username', 'password_enc',
              'from_email', 'from_name', 'recipients', 'timeout',
              'status', 'status_msg', 'last_test')


@admin.register(ExternalDatabase)
class ExternalDatabaseAdmin(admin.ModelAdmin):
    list_display = ('db_type', 'host', 'port', 'database', 'username',
                    'enabled', 'status', 'last_test', 'updated_at')
    list_filter = ('enabled', 'db_type', 'status')
    search_fields = ('host', 'database', 'username')
    fields = ('db_type', 'host', 'port', 'database', 'username', 'password_enc',
              'timeout', 'enabled', 'remark', 'status', 'status_msg', 'last_test')
