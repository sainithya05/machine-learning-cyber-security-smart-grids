from django.urls import path
from accounts import admin_views

app_name = 'admin_panel'
urlpatterns = [
    path('', admin_views.admin_dashboard, name='dashboard'),
    path('users/', admin_views.manage_users, name='users'),
    path('users/<int:pk>/edit/', admin_views.edit_user, name='edit_user'),
    path('users/<int:pk>/delete/', admin_views.delete_user, name='delete_user'),
    path('users/<int:pk>/toggle/', admin_views.toggle_user_status, name='toggle_user'),
    path('login-history/', admin_views.login_history, name='login_history'),
    path('model-info/', admin_views.model_info, name='model_info'),
    path('system-monitor/', admin_views.system_monitor, name='system_monitor'),
    path('audit-log/', admin_views.audit_log, name='audit_log'),
    path('alerts/resolve/<int:pk>/', admin_views.admin_resolve_alert, name='resolve_alert'),
    path('alerts/delete/<int:pk>/', admin_views.admin_delete_alert, name='delete_alert'),
    path('clear-traffic/', admin_views.clear_traffic, name='clear_traffic'),
]
