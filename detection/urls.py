from django.urls import path
from . import views

app_name = 'detection'
urlpatterns = [
    path('alerts/', views.alert_list, name='alerts'),
    path('alerts/<int:pk>/', views.alert_detail, name='alert_detail'),
    path('alerts/<int:pk>/resolve/', views.resolve_alert, name='resolve_alert'),
    path('traffic/', views.traffic_list, name='traffic_list'),
    path('traffic/<int:pk>/', views.traffic_detail, name='traffic_detail'),
    path('statistics/', views.statistics_view, name='statistics'),
]
