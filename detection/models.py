from django.db import models
from django.conf import settings
import django

class NetworkTrafficRecord(models.Model):
    timestamp = models.DateTimeField()
    src_ip = models.GenericIPAddressField()
    dst_ip = models.GenericIPAddressField()
    protocol = models.CharField(max_length=20)
    packet_length = models.IntegerField()
    inter_arrival_time = models.FloatField()
    payload_entropy = models.FloatField()
    port = models.IntegerField()
    flag = models.CharField(max_length=10)
    num_connections = models.IntegerField()
    error_rate = models.FloatField()
    cpu_usage = models.FloatField()
    memory_usage = models.FloatField()
    label = models.CharField(max_length=30)
    is_anomaly = models.BooleanField(default=False)
    uploaded_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='uploaded_records'
    )

    def __str__(self):
        return f"{self.timestamp} | {self.src_ip} → {self.dst_ip} | {self.label}"

class AnomalyAlert(models.Model):
    SEVERITY = [('Low','Low'),('Medium','Medium'),('High','High'),('Critical','Critical')]
    traffic_record = models.ForeignKey(NetworkTrafficRecord, on_delete=models.CASCADE)
    detected_at = models.DateTimeField(auto_now_add=True)
    severity = models.CharField(max_length=20, choices=SEVERITY)
    attack_type = models.CharField(max_length=50)
    affected_device = models.CharField(max_length=100)
    protocol = models.CharField(max_length=20)
    description = models.TextField()
    is_resolved = models.BooleanField(default=False)

    def __str__(self):
        return f"[{self.severity}] {self.attack_type} at {self.detected_at}"
