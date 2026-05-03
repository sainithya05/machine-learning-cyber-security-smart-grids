from django.urls import path
from . import views

app_name = 'data_pipeline'
urlpatterns = [
    path('upload/', views.upload_data, name='upload'),
    path('logs/', views.ingestion_logs, name='logs'),
]
