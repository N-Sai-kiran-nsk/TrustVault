from django.contrib import admin
from django.urls import include, path
from django.views.generic import RedirectView

from .views import health

urlpatterns = [
    path('healthz/', health, name='health'),
    path('', RedirectView.as_view(pattern_name='dashboard', permanent=False)),
    path('admin/', admin.site.urls),
    path('accounts/', include('accounts.urls')),
    path('documents/', include('documents.urls')),
    path('audit/', include('audit.urls')),
]
