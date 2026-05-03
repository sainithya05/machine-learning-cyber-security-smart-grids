from django.shortcuts import render, get_object_or_404, redirect
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.db.models import Count, Q
from .models import NetworkTrafficRecord, AnomalyAlert
from .forms import FilterForm

@login_required
def alert_list(request):
    form = FilterForm(request.GET or None)
    alerts = AnomalyAlert.objects.select_related('traffic_record').order_by('-detected_at')

    # restrict alerts to records uploaded by the user unless staff/admin
    if not (request.user.is_staff or getattr(request.user, 'role', '') == 'Admin'):
        alerts = alerts.filter(traffic_record__uploaded_by=request.user)

    if form.is_valid():
        if form.cleaned_data.get('protocol'):
            alerts = alerts.filter(protocol=form.cleaned_data['protocol'])
        if form.cleaned_data.get('severity'):
            alerts = alerts.filter(severity=form.cleaned_data['severity'])
        if form.cleaned_data.get('date_from'):
            alerts = alerts.filter(detected_at__date__gte=form.cleaned_data['date_from'])
        if form.cleaned_data.get('date_to'):
            alerts = alerts.filter(detected_at__date__lte=form.cleaned_data['date_to'])
        if form.cleaned_data.get('is_resolved') != '':
            val = form.cleaned_data.get('is_resolved')
            if val is not None and val != '':
                alerts = alerts.filter(is_resolved=(val == '1'))

    return render(request, 'detection/alert_list.html', {'alerts': alerts, 'form': form})

@login_required
def alert_detail(request, pk):
    alert = get_object_or_404(AnomalyAlert, pk=pk)
    if not (request.user.is_staff or getattr(request.user, 'role', '') == 'Admin'):
        if alert.traffic_record.uploaded_by != request.user:
            return get_object_or_404(AnomalyAlert, pk=0)  # will raise 404
    return render(request, 'detection/alert_detail.html', {'alert': alert})

@login_required
def resolve_alert(request, pk):
    alert = get_object_or_404(AnomalyAlert, pk=pk)
    if not (request.user.is_staff or getattr(request.user, 'role', '') == 'Admin'):
        if alert.traffic_record.uploaded_by != request.user:
            messages.error(request, 'Permission denied.')
            return redirect('detection:alerts')
    alert.is_resolved = True
    alert.save()
    messages.success(request, f'Alert #{pk} marked as resolved.')
    return redirect('detection:alerts')

@login_required
def traffic_list(request):
    protocol = request.GET.get('protocol', '')
    records = NetworkTrafficRecord.objects.order_by('-timestamp')
    if not (request.user.is_staff or getattr(request.user, 'role', '') == 'Admin'):
        records = records.filter(uploaded_by=request.user)
    if protocol:
        records = records.filter(protocol=protocol)
    return render(request, 'detection/traffic_list.html', {'records': records, 'protocol': protocol})

@login_required
def traffic_detail(request, pk):
    record = get_object_or_404(NetworkTrafficRecord, pk=pk)
    if not (request.user.is_staff or getattr(request.user, 'role', '') == 'Admin'):
        if record.uploaded_by != request.user:
            return get_object_or_404(NetworkTrafficRecord, pk=0)
    return render(request, 'detection/traffic_detail.html', {'record': record})

@login_required
def statistics_view(request):
    qs_records = NetworkTrafficRecord.objects.all()
    qs_alerts = AnomalyAlert.objects.all()
    if not (request.user.is_staff or getattr(request.user, 'role', '') == 'Admin'):
        qs_records = qs_records.filter(uploaded_by=request.user)
        qs_alerts = qs_alerts.filter(traffic_record__uploaded_by=request.user)

    total = qs_records.count()
    total_anomaly = qs_records.filter(is_anomaly=True).count()
    by_protocol = qs_records.values('protocol').annotate(count=Count('id'))
    by_attack = qs_alerts.values('attack_type').annotate(count=Count('id'))
    by_severity = qs_alerts.values('severity').annotate(count=Count('id'))
    context = {
        'total': total,
        'total_anomaly': total_anomaly,
        'total_normal': total - total_anomaly,
        'by_protocol': list(by_protocol),
        'by_attack': list(by_attack),
        'by_severity': list(by_severity),
    }
    return render(request, 'detection/statistics.html', context)
