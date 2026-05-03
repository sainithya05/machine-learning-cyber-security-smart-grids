import os
import json
import joblib
import psutil
from datetime import datetime, timedelta

from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.db.models import Count, Q
from django.utils import timezone

from .models import CustomUser, LoginHistory
from .forms import AdminUserEditForm
from .decorators import role_required
from detection.models import NetworkTrafficRecord, AnomalyAlert
from data_pipeline.models import DataIngestionLog

MODEL_PATH = 'detection/ml_models/'


# ─────────────────────────────────────────────────────────────────
# ADMIN DASHBOARD — Overview
# ─────────────────────────────────────────────────────────────────
@login_required
@role_required('Admin')
def admin_dashboard(request):
    # User stats
    total_users   = CustomUser.objects.count()
    active_users  = CustomUser.objects.filter(is_active=True).count()
    by_role       = list(CustomUser.objects.values('role').annotate(count=Count('id')))

    # Traffic & anomaly stats
    total_traffic  = NetworkTrafficRecord.objects.count()
    total_anomaly  = AnomalyAlert.objects.count()
    unresolved     = AnomalyAlert.objects.filter(is_resolved=False).count()
    critical_count = AnomalyAlert.objects.filter(severity='Critical', is_resolved=False).count()

    # Last 7 days anomaly trend
    today = timezone.now().date()
    trend_labels = []
    trend_data   = []
    for i in range(6, -1, -1):
        day = today - timedelta(days=i)
        count = AnomalyAlert.objects.filter(detected_at__date=day).count()
        trend_labels.append(day.strftime('%b %d'))
        trend_data.append(count)

    # Severity breakdown
    by_severity = list(AnomalyAlert.objects.values('severity').annotate(count=Count('id')))

    # Attack type breakdown
    by_attack = list(AnomalyAlert.objects.values('attack_type').annotate(count=Count('id')))

    # Protocol breakdown
    by_protocol = list(NetworkTrafficRecord.objects.values('protocol').annotate(count=Count('id')))

    # Recent ingestions
    recent_ingestions = DataIngestionLog.objects.order_by('-ingested_at')[:5]

    # Recent critical alerts
    recent_critical = AnomalyAlert.objects.filter(
        severity='Critical', is_resolved=False
    ).order_by('-detected_at')[:5]

    # Recent logins
    recent_logins = LoginHistory.objects.select_related('user').order_by('-login_time')[:6]

    context = {
        'total_users': total_users,
        'active_users': active_users,
        'by_role': by_role,
        'total_traffic': total_traffic,
        'total_anomaly': total_anomaly,
        'unresolved': unresolved,
        'critical_count': critical_count,
        'trend_labels': json.dumps(trend_labels),
        'trend_data': json.dumps(trend_data),
        'sev_labels': json.dumps([x['severity'] for x in by_severity]),
        'sev_data': json.dumps([x['count'] for x in by_severity]),
        'attack_labels': json.dumps([x['attack_type'] for x in by_attack]),
        'attack_data': json.dumps([x['count'] for x in by_attack]),
        'proto_labels': json.dumps([x['protocol'] for x in by_protocol]),
        'proto_data': json.dumps([x['count'] for x in by_protocol]),
        'recent_ingestions': recent_ingestions,
        'recent_critical': recent_critical,
        'recent_logins': recent_logins,
    }
    return render(request, 'admin_panel/dashboard.html', context)


# ─────────────────────────────────────────────────────────────────
# USER MANAGEMENT
# ─────────────────────────────────────────────────────────────────
@login_required
@role_required('Admin')
def manage_users(request):
    query = request.GET.get('q', '')
    role  = request.GET.get('role', '')
    users = CustomUser.objects.order_by('-date_joined')
    if query:
        users = users.filter(Q(username__icontains=query) | Q(email__icontains=query))
    if role:
        users = users.filter(role=role)
    return render(request, 'admin_panel/users.html', {
        'users': users, 'query': query, 'role': role
    })


@login_required
@role_required('Admin')
def edit_user(request, pk):
    user = get_object_or_404(CustomUser, pk=pk)
    form = AdminUserEditForm(request.POST or None, instance=user)
    if request.method == 'POST' and form.is_valid():
        form.save()
        messages.success(request, f'User {user.username} updated successfully.')
        return redirect('admin_panel:users')
    return render(request, 'admin_panel/edit_user.html', {'form': form, 'target_user': user})


@login_required
@role_required('Admin')
def delete_user(request, pk):
    user = get_object_or_404(CustomUser, pk=pk)
    if request.method == 'POST':
        name = user.username
        user.delete()
        messages.success(request, f'User {name} deleted.')
        return redirect('admin_panel:users')
    return render(request, 'admin_panel/delete_user.html', {'target_user': user})


@login_required
@role_required('Admin')
def toggle_user_status(request, pk):
    user = get_object_or_404(CustomUser, pk=pk)
    user.is_active = not user.is_active
    user.save()
    status = 'activated' if user.is_active else 'deactivated'
    messages.success(request, f'User {user.username} {status}.')
    return redirect('admin_panel:users')


# ─────────────────────────────────────────────────────────────────
# LOGIN HISTORY
# ─────────────────────────────────────────────────────────────────
@login_required
@role_required('Admin')
def login_history(request):
    history = LoginHistory.objects.select_related('user').order_by('-login_time')
    user_filter = request.GET.get('user', '')
    if user_filter:
        history = history.filter(user__username__icontains=user_filter)
    return render(request, 'admin_panel/login_history.html', {
        'history': history[:200], 'user_filter': user_filter
    })


# ─────────────────────────────────────────────────────────────────
# ML MODEL MANAGEMENT
# ─────────────────────────────────────────────────────────────────
@login_required
@role_required('Admin')
def model_info(request):
    model_files = {}
    model_names = ['rf_model.pkl', 'scaler.pkl', 'le_proto.pkl', 'le_flag.pkl']

    for fname in model_names:
        fpath = os.path.join(MODEL_PATH, fname)
        if os.path.exists(fpath):
            stat = os.stat(fpath)
            model_files[fname] = {
                'exists': True,
                'size_kb': round(stat.st_size / 1024, 2),
                'modified': datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
            }
        else:
            model_files[fname] = {'exists': False, 'size_kb': 0, 'modified': 'N/A'}

    # Load model feature importances if model exists
    feature_importance = []
    rf_path = os.path.join(MODEL_PATH, 'rf_model.pkl')
    if os.path.exists(rf_path):
        clf = joblib.load(rf_path)
        features = ['packet_length', 'inter_arrival_time', 'payload_entropy', 'port',
                    'num_connections', 'error_rate', 'cpu_usage', 'memory_usage',
                    'protocol_enc', 'flag_enc']
        feature_importance = sorted(
            zip(features, clf.feature_importances_),
            key=lambda x: x[1], reverse=True
        )
        n_estimators = clf.n_estimators
        max_depth    = clf.max_depth
    else:
        n_estimators = 'N/A'
        max_depth    = 'N/A'

    # Detection stats
    total_predictions = NetworkTrafficRecord.objects.count()
    total_anomalies   = NetworkTrafficRecord.objects.filter(is_anomaly=True).count()
    detection_rate    = round((total_anomalies / total_predictions * 100), 2) if total_predictions > 0 else 0

    context = {
        'model_files': model_files,
        'feature_importance': feature_importance,
        'n_estimators': n_estimators,
        'max_depth': max_depth,
        'total_predictions': total_predictions,
        'total_anomalies': total_anomalies,
        'detection_rate': detection_rate,
    }
    return render(request, 'admin_panel/model_info.html', context)


# ─────────────────────────────────────────────────────────────────
# SYSTEM MONITOR
# ─────────────────────────────────────────────────────────────────
@login_required
@role_required('Admin')
def system_monitor(request):
    cpu     = psutil.cpu_percent(interval=1)
    mem     = psutil.virtual_memory()
    disk    = psutil.disk_usage('/')
    net     = psutil.net_io_counters()
    boot_time = datetime.fromtimestamp(psutil.boot_time()).strftime('%Y-%m-%d %H:%M:%S')

    context = {
        'cpu_percent': cpu,
        'mem_total':   round(mem.total / (1024**3), 2),
        'mem_used':    round(mem.used  / (1024**3), 2),
        'mem_percent': mem.percent,
        'disk_total':  round(disk.total / (1024**3), 2),
        'disk_used':   round(disk.used  / (1024**3), 2),
        'disk_percent': disk.percent,
        'net_sent':    round(net.bytes_sent / (1024**2), 2),
        'net_recv':    round(net.bytes_recv / (1024**2), 2),
        'boot_time':   boot_time,
    }
    return render(request, 'admin_panel/system_monitor.html', context)


# ─────────────────────────────────────────────────────────────────
# AUDIT LOG
# ─────────────────────────────────────────────────────────────────
@login_required
@role_required('Admin')
def audit_log(request):
    ingestion_logs = DataIngestionLog.objects.order_by('-ingested_at')[:100]
    login_logs     = LoginHistory.objects.select_related('user').order_by('-login_time')[:50]
    resolved_alerts = AnomalyAlert.objects.filter(
        is_resolved=True).order_by('-detected_at')[:50]
    return render(request, 'admin_panel/audit_log.html', {
        'ingestion_logs': ingestion_logs,
        'login_logs': login_logs,
        'resolved_alerts': resolved_alerts,
    })


# ─────────────────────────────────────────────────────────────────
# ALERT MANAGEMENT (Admin)
# ─────────────────────────────────────────────────────────────────
@login_required
@role_required('Admin')
def admin_resolve_alert(request, pk):
    alert = get_object_or_404(AnomalyAlert, pk=pk)
    alert.is_resolved = True
    alert.save()
    messages.success(request, f'Alert #{pk} resolved.')
    return redirect('admin_panel:dashboard')


@login_required
@role_required('Admin')
def admin_delete_alert(request, pk):
    alert = get_object_or_404(AnomalyAlert, pk=pk)
    if request.method == 'POST':
        alert.delete()
        messages.success(request, f'Alert #{pk} deleted.')
    return redirect('admin_panel:dashboard')


# ─────────────────────────────────────────────────────────────────
# CLEAR ALL TRAFFIC DATA
# ─────────────────────────────────────────────────────────────────
@login_required
@role_required('Admin')
def clear_traffic(request):
    if request.method == 'POST':
        AnomalyAlert.objects.all().delete()
        NetworkTrafficRecord.objects.all().delete()
        DataIngestionLog.objects.all().delete()
        messages.success(request, 'All traffic records, alerts, and ingestion logs cleared.')
    return redirect('admin_panel:dashboard')
