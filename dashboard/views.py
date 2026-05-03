import json
from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from django.db.models import Count
from detection.models import NetworkTrafficRecord, AnomalyAlert
from data_pipeline.models import DataIngestionLog

@login_required
def home(request):
    # scope data to the requesting user unless they're staff or Admin
    last_ingest = DataIngestionLog.objects.order_by('-ingested_at').first()
    if not (request.user.is_staff or getattr(request.user, 'role', '') == 'Admin'):
        total_records = NetworkTrafficRecord.objects.filter(uploaded_by=request.user).count()
        total_anomalies = AnomalyAlert.objects.filter(traffic_record__uploaded_by=request.user).count()
        unresolved = AnomalyAlert.objects.filter(is_resolved=False, traffic_record__uploaded_by=request.user).count()
        resolved = AnomalyAlert.objects.filter(is_resolved=True, traffic_record__uploaded_by=request.user).count()
        recent_alerts = AnomalyAlert.objects.select_related('traffic_record').filter(traffic_record__uploaded_by=request.user).order_by('-detected_at')[:10]
        by_type = list(AnomalyAlert.objects.filter(traffic_record__uploaded_by=request.user).values('attack_type').annotate(count=Count('id')))
        by_severity = list(AnomalyAlert.objects.filter(traffic_record__uploaded_by=request.user).values('severity').annotate(count=Count('id')))
        by_protocol = list(NetworkTrafficRecord.objects.filter(uploaded_by=request.user).values('protocol').annotate(count=Count('id')))
    else:
        total_records = NetworkTrafficRecord.objects.count()
        total_anomalies = AnomalyAlert.objects.count()
        unresolved = AnomalyAlert.objects.filter(is_resolved=False).count()
        resolved = AnomalyAlert.objects.filter(is_resolved=True).count()
        recent_alerts = AnomalyAlert.objects.select_related('traffic_record').order_by('-detected_at')[:10]
        by_type = list(AnomalyAlert.objects.values('attack_type').annotate(count=Count('id')))
        by_severity = list(AnomalyAlert.objects.values('severity').annotate(count=Count('id')))
        by_protocol = list(NetworkTrafficRecord.objects.values('protocol').annotate(count=Count('id')))

    context = {
        'total_records': total_records,
        'total_anomalies': total_anomalies,
        'unresolved': unresolved,
        'resolved': resolved,
        'recent_alerts': recent_alerts,
        'last_ingest': last_ingest,
        'chart_labels': json.dumps([x['attack_type'] for x in by_type]),
        'chart_data': json.dumps([x['count'] for x in by_type]),
        'sev_labels': json.dumps([x['severity'] for x in by_severity]),
        'sev_data': json.dumps([x['count'] for x in by_severity]),
        'proto_labels': json.dumps([x['protocol'] for x in by_protocol]),
        'proto_data': json.dumps([x['count'] for x in by_protocol]),
    }
    return render(request, 'dashboard/home.html', context)
