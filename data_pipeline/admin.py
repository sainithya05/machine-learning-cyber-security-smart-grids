from django.contrib import admin
from .models import DataIngestionLog

@admin.register(DataIngestionLog)
class IngestionAdmin(admin.ModelAdmin):
    list_display = ['ingested_at', 'records_added', 'source', 'status']
    list_filter = ['status']
    readonly_fields = ['ingested_at']
