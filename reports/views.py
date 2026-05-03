from django.shortcuts import render
from django.contrib.auth.decorators import login_required
from django.http import HttpResponse
from django.db.models import Count
from detection.models import AnomalyAlert, NetworkTrafficRecord
from .forms import ReportFilterForm
import openpyxl
from openpyxl.styles import Font, PatternFill, Alignment
import io
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet

@login_required
def report_list(request):
    form = ReportFilterForm(request.GET or None)
    alerts = AnomalyAlert.objects.select_related('traffic_record').order_by('-detected_at')
    if not (request.user.is_staff or getattr(request.user, 'role', '') == 'Admin'):
        alerts = alerts.filter(traffic_record__uploaded_by=request.user)

    if form.is_valid():
        if form.cleaned_data.get('attack_type'):
            alerts = alerts.filter(attack_type=form.cleaned_data['attack_type'])
        if form.cleaned_data.get('severity'):
            alerts = alerts.filter(severity=form.cleaned_data['severity'])
        if form.cleaned_data.get('date_from'):
            alerts = alerts.filter(detected_at__date__gte=form.cleaned_data['date_from'])
        if form.cleaned_data.get('date_to'):
            alerts = alerts.filter(detected_at__date__lte=form.cleaned_data['date_to'])

    summary = {
        'total': alerts.count(),
        'critical': alerts.filter(severity='Critical').count(),
        'high': alerts.filter(severity='High').count(),
        'resolved': alerts.filter(is_resolved=True).count(),
        'unresolved': alerts.filter(is_resolved=False).count(),
    }
    return render(request, 'reports/list.html', {'alerts': alerts, 'form': form, 'summary': summary})

@login_required
def export_excel(request):
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Anomaly Report"

    headers = ['ID', 'Attack Type', 'Severity', 'Affected Device', 'Protocol',
               'Detected At', 'Resolved', 'Description']
    header_fill = PatternFill("solid", fgColor="1E3A5F")
    for col, h in enumerate(headers, 1):
        cell = ws.cell(row=1, column=col, value=h)
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal='center')

    sev_colors = {'Critical': 'DC3545', 'High': 'FD7E14', 'Medium': 'FFC107', 'Low': '198754'}
    alerts_qs = AnomalyAlert.objects.all()
    if not (request.user.is_staff or getattr(request.user, 'role', '') == 'Admin'):
        alerts_qs = alerts_qs.filter(traffic_record__uploaded_by=request.user)
    for row_num, a in enumerate(alerts_qs, 2):
        ws.append([a.id, a.attack_type, a.severity, a.affected_device,
                   a.protocol, str(a.detected_at), 'Yes' if a.is_resolved else 'No', a.description])
        color = sev_colors.get(a.severity, 'FFFFFF')
        ws.cell(row=row_num, column=3).fill = PatternFill("solid", fgColor=color)

    for col in ws.columns:
        ws.column_dimensions[col[0].column_letter].width = 20

    response = HttpResponse(
        content_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    response['Content-Disposition'] = 'attachment; filename=smartgrid_anomaly_report.xlsx'
    wb.save(response)
    return response

@login_required
def export_pdf(request):
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4)
    styles = getSampleStyleSheet()
    elements = []

    elements.append(Paragraph("SmartGrid ICS — Anomaly Detection Report", styles['Title']))
    elements.append(Spacer(1, 12))
    total_alerts = AnomalyAlert.objects.all()
    if not (request.user.is_staff or getattr(request.user, 'role', '') == 'Admin'):
        total_alerts = total_alerts.filter(traffic_record__uploaded_by=request.user)
    elements.append(Paragraph(f"Total Anomalies: {total_alerts.count()} | "
                               f"Unresolved: {total_alerts.filter(is_resolved=False).count()}",
                               styles['Normal']))
    elements.append(Spacer(1, 12))

    data = [['#', 'Attack Type', 'Severity', 'Device', 'Protocol', 'Detected At', 'Status']]
    alerts_pdf_qs = AnomalyAlert.objects.order_by('-detected_at')[:50]
    if not (request.user.is_staff or getattr(request.user, 'role', '') == 'Admin'):
        alerts_pdf_qs = AnomalyAlert.objects.order_by('-detected_at').filter(traffic_record__uploaded_by=request.user)[:50]
    for a in alerts_pdf_qs:
        data.append([str(a.id), a.attack_type, a.severity, a.affected_device,
                     a.protocol, a.detected_at.strftime('%Y-%m-%d %H:%M'),
                     'Resolved' if a.is_resolved else 'Active'])

    table = Table(data, repeatRows=1)
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1E3A5F')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 8),
        ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.HexColor('#F8F9FA'), colors.white]),
        ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
        ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
    ]))
    elements.append(table)
    doc.build(elements)
    buf.seek(0)
    response = HttpResponse(buf, content_type='application/pdf')
    response['Content-Disposition'] = 'attachment; filename=smartgrid_anomaly_report.pdf'
    return response
