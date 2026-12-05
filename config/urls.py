from django.contrib import admin
from django.urls import include, path
from django.views import defaults as default_views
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

handler403 = default_views.permission_denied
handler404 = default_views.page_not_found
handler500 = default_views.server_error
