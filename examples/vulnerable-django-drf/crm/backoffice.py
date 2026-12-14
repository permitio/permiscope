"""Back-office API for the sales-operations team: reassign accounts, fix deals, manage reps."""

from django.contrib.auth import get_user_model
from rest_framework import viewsets
from rest_framework.permissions import IsAdminUser

from .models import Account, Deal
from .serializers import AccountSerializer, DealSerializer, UserSerializer


class RepViewSet(viewsets.ModelViewSet):
    queryset = get_user_model().objects.order_by("username")
    serializer_class = UserSerializer
    permission_classes = [IsAdminUser]


class AllAccountsViewSet(viewsets.ModelViewSet):
    queryset = Account.objects.select_related("owner").order_by("name")
    serializer_class = AccountSerializer
    permission_classes = [IsAdminUser]


class AllDealsViewSet(viewsets.ModelViewSet):
    queryset = Deal.objects.select_related("account", "owner").order_by("-updated_at")
    serializer_class = DealSerializer
    permission_classes = [IsAdminUser]
