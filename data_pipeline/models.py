from django.db import models
from django.conf import settings


class DataIngestionLog(models.Model):
    STATUS_CHOICES = [
        ('success', 'Success'),
        ('partial', 'Partial'),
        ('failed',  'Failed'),
    ]

    source        = models.CharField(max_length=255)
    records_added = models.IntegerField(default=0)
    status        = models.CharField(max_length=20, choices=STATUS_CHOICES, default='success')
    ingested_at   = models.DateTimeField(auto_now_add=True)
    ingested_by   = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='ingestion_logs'
    )
    notes         = models.TextField(blank=True, null=True)

    class Meta:
        ordering = ['-ingested_at']

    def __str__(self):
        return f"{self.source} — {self.records_added} records ({self.status})"
