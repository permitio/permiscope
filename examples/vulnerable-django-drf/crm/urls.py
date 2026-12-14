from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import backoffice, views

router = DefaultRouter()
router.register("accounts", views.AccountViewSet, basename="account")
router.register("deals", views.DealViewSet, basename="deal")
router.register("ops/reps", backoffice.RepViewSet, basename="ops-rep")
router.register("ops/accounts", backoffice.AllAccountsViewSet, basename="ops-account")
router.register("ops/deals", backoffice.AllDealsViewSet, basename="ops-deal")

urlpatterns = [
    path("", include(router.urls)),
    path("me/", views.current_user, name="current-user"),
    path("contacts/", views.contact_list, name="contact-list"),
    path("contacts/<int:pk>/", views.contact_detail, name="contact-detail"),
    path("deals/<int:pk>/stage/", views.update_deal_stage, name="deal-stage"),
]
