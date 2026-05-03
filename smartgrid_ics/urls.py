from django.contrib import admin
from django.urls import path, include
from django.shortcuts import redirect

urlpatterns = [
    path('admin/', admin.site.urls),
    path('accounts/', include('accounts.urls', namespace='accounts')),
    path('dashboard/', include('dashboard.urls', namespace='dashboard')),
    path('data/', include('data_pipeline.urls', namespace='data_pipeline')),
    path('detection/', include('detection.urls', namespace='detection')),
    path('reports/', include('reports.urls', namespace='reports')),
    path('admin-panel/', include('accounts.admin_urls', namespace='admin_panel')),  # NEW
    path('', lambda req, **kw: redirect('/dashboard/')),
]
