from django.contrib import admin
from django.urls import path
from django.contrib.auth import views as auth_views

from . import views

admin.site.site_header = '统一备份管理系统'
admin.site.site_title = '统一备份管理系统'
admin.site.index_title = '后台管理'

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', views.home, name='home'),
    path('api/policies/', views.api_policies, name='api_policies'),
    path('api/policies/export/', views.api_policies_export, name='api_policies_export'),
    path('api/policies/<int:pk>/detail/', views.api_policy_detail, name='api_policy_detail'),
    path('api/policies/<int:pk>/app_system/', views.api_policy_app_system, name='api_policy_app_system'),
    path('api/sets/<int:pk>/files/', views.api_set_files, name='api_set_files'),
    path('api/pools/', views.api_pools, name='api_pools'),
    path('api/storage/servers/', views.api_storage_servers, name='api_storage_servers'),
    path('api/storage/oob/', views.api_storage_oob, name='api_storage_oob'),
    path('api/oob/check/', views.api_oob_check, name='api_oob_check'),
    path('api/tape/resources/', views.api_tape_resources, name='api_tape_resources'),
    path('api/alerts/', views.api_alerts, name='api_alerts'),
    path('api/alerts/sync/', views.api_alert_sync, name='api_alert_sync'),
    path('api/dashboard/', views.api_dashboard, name='api_dashboard'),
    path('api/platforms/', views.api_platforms, name='api_platforms'),
    path('api/platforms/<int:pk>/', views.api_platform_detail, name='api_platform_detail'),
    path('api/platforms/<int:pk>/test/', views.api_platform_test, name='api_platform_test'),
    path('api/platforms/<int:pk>/sync/', views.api_platform_sync, name='api_platform_sync'),
    path('api/platforms/<int:pk>/console_login/', views.api_platform_console_login, name='api_platform_console_login'),
    path('api/platforms/<int:pk>/console_cred/', views.api_platform_console_cred, name='api_platform_console_cred'),
    path('api/sync/log/', views.api_sync_log, name='api_sync_log'),
    path('api/mail/', views.api_mail_config, name='api_mail_config'),
    path('api/mail/test/', views.api_mail_test, name='api_mail_test'),
    path('api/db/', views.api_db_config, name='api_db_config'),
    path('api/db/test/', views.api_db_test, name='api_db_test'),
    path('api/itsm/', views.api_itsm_config, name='api_itsm_config'),
    path('api/itsm/test/', views.api_itsm_test, name='api_itsm_test'),
    path('api/appsystems/', views.api_app_systems, name='api_app_systems'),
    path('api/appsystems/sync/', views.api_app_system_sync, name='api_app_system_sync'),
    path('api/inspection/', views.api_inspection, name='api_inspection'),
    path('api/inspection/daily/', views.api_inspection_daily, name='api_inspection_daily'),
    path('api/inspection/daily/run/', views.api_inspection_daily_run, name='api_inspection_daily_run'),
    path('api/inspection/daily/<int:pk>/', views.api_inspection_daily_detail, name='api_inspection_daily_detail'),
    path('api/inspection/daily/<int:pk>/mail/', views.api_inspection_daily_mail, name='api_inspection_daily_mail'),
    path('api/reports/', views.api_reports, name='api_reports'),
    path('api/itsm/backupinfo/', views.api_itsm_backupinfo, name='api_itsm_backupinfo'),
    path('api/itsm/backupinfo/sync/', views.api_itsm_backupinfo_sync, name='api_itsm_backupinfo_sync'),
    path('api/platform/<int:platform_id>/hosts/', views.api_platform_hosts, name='api_platform_hosts'),
    path('api/platform/<int:platform_id>/fs/', views.api_platform_fs, name='api_platform_fs'),
    path('api/ticket/execute/', views.api_ticket_execute, name='api_ticket_execute'),
    path('api/users/', views.api_users, name='api_users'),
    path('api/users/create/', views.api_user_create, name='api_user_create'),
    path('api/users/<int:pk>/toggle/', views.api_user_toggle, name='api_user_toggle'),
    path('api/users/<int:pk>/password/', views.api_user_password, name='api_user_password'),
    path('api/users/<int:pk>/readonly/', views.api_user_readonly, name='api_user_readonly'),
    path('accounts/login/', auth_views.LoginView.as_view(template_name='registration/login.html'), name='login'),
    path('accounts/logout/', auth_views.LogoutView.as_view(next_page='login'), name='logout'),
]
