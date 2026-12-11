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
    path('api/policies/<int:pk>/detail/', views.api_policy_detail, name='api_policy_detail'),
    path('api/sets/<int:pk>/files/', views.api_set_files, name='api_set_files'),
    path('api/pools/', views.api_pools, name='api_pools'),
    path('api/dashboard/', views.api_dashboard, name='api_dashboard'),
    path('api/platforms/', views.api_platforms, name='api_platforms'),
    path('api/platforms/<int:pk>/', views.api_platform_detail, name='api_platform_detail'),
    path('api/platforms/<int:pk>/test/', views.api_platform_test, name='api_platform_test'),
    path('api/platforms/<int:pk>/sync/', views.api_platform_sync, name='api_platform_sync'),
    path('api/sync/log/', views.api_sync_log, name='api_sync_log'),
    path('api/mail/', views.api_mail_config, name='api_mail_config'),
    path('api/mail/test/', views.api_mail_test, name='api_mail_test'),
    path('api/db/', views.api_db_config, name='api_db_config'),
    path('api/db/test/', views.api_db_test, name='api_db_test'),
    path('api/platform/<int:platform_id>/hosts/', views.api_platform_hosts, name='api_platform_hosts'),
    path('api/platform/<int:platform_id>/fs/', views.api_platform_fs, name='api_platform_fs'),
    path('api/ticket/execute/', views.api_ticket_execute, name='api_ticket_execute'),
    path('accounts/login/', auth_views.LoginView.as_view(template_name='registration/login.html'), name='login'),
    path('accounts/logout/', auth_views.LogoutView.as_view(next_page='login'), name='logout'),
]
