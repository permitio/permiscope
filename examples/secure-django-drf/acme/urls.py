"""URL configuration for the Acme CRM project."""

from django.contrib import admin
from django.urls import include, path
from rest_framework.authtoken.views import ObtainAuthToken

from crm.throttling import SignInThrottle

urlpatterns = [
    path("admin/", admin.site.urls),
    path("api/", include("crm.urls")),
    # ObtainAuthToken opts out of the default throttles, so it needs its own.
    path("api/auth/token/", ObtainAuthToken.as_view(throttle_classes=[SignInThrottle]), name="api-token"),
    path("api-auth/", include("rest_framework.urls")),
]
