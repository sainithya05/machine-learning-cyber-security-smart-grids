from django.contrib import admin
from .models import NetworkTrafficRecord, AnomalyAlert

@admin.register(NetworkTrafficRecord)
class TrafficAdmin(admin.ModelAdmin):
    list_display = ['timestamp', 'src_ip', 'dst_ip', 'protocol', 'label', 'is_anomaly']
    list_filter = ['is_anomaly', 'protocol', 'label']
    search_fields = ['src_ip', 'dst_ip']

@admin.register(AnomalyAlert)
class AlertAdmin(admin.ModelAdmin):
    list_display = ['detected_at', 'attack_type', 'severity', 'affected_device', 'protocol', 'is_resolved']
    list_filter = ['severity', 'is_resolved', 'attack_type']
    search_fields = ['affected_device', 'attack_type']
    actions = ['mark_resolved']

    def mark_resolved(self, request, queryset):
        queryset.update(is_resolved=True)
        self.message_user(request, "Selected alerts marked as resolved.")
    mark_resolved.short_description = "Mark selected alerts as resolved"
