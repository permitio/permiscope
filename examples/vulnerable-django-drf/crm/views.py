import json

from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET
from rest_framework import viewsets
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response

from .models import Account, Contact, Deal
from .serializers import AccountSerializer, DealSerializer, UserSerializer


class AccountViewSet(viewsets.ModelViewSet):
    """Accounts owned by the signed-in sales rep."""

    serializer_class = AccountSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return (
            Account.objects.filter(owner=self.request.user)
            .prefetch_related("contacts")
            .order_by("name")
        )

    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)


class DealViewSet(viewsets.ModelViewSet):
    queryset = Deal.objects.all()
    serializer_class = DealSerializer

    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def current_user(request: Request) -> Response:
    """Profile of the signed-in user, shown in the SPA header."""
    return Response(UserSerializer(request.user).data)


def _contact_payload(contact: Contact) -> dict:
    return {
        "id": contact.pk,
        "account": {"id": contact.account_id, "name": contact.account.name},
        "first_name": contact.first_name,
        "last_name": contact.last_name,
        "email": contact.email,
        "phone": contact.phone,
        "title": contact.title,
        "notes": contact.notes,
    }


@login_required
@require_GET
def contact_list(request: HttpRequest) -> JsonResponse:
    contacts = (
        Contact.objects.filter(account__owner=request.user)
        .select_related("account")
        .order_by("last_name", "first_name")[:200]
    )
    return JsonResponse({"results": [_contact_payload(c) for c in contacts]})


@login_required
@require_GET
def contact_detail(request: HttpRequest, pk: int) -> JsonResponse:
    contact = get_object_or_404(Contact, pk=pk)
    return JsonResponse(_contact_payload(contact))


@csrf_exempt
@login_required
def update_deal_stage(request: HttpRequest, pk: int) -> JsonResponse:
    """Move a deal to another pipeline stage (drag-and-drop on the pipeline board)."""
    if request.method != "POST":
        return JsonResponse({"detail": "Method not allowed"}, status=405)

    deal = get_object_or_404(Deal, pk=pk, owner=request.user)
    try:
        payload = json.loads(request.body)
    except json.JSONDecodeError:
        return JsonResponse({"detail": "Invalid JSON"}, status=400)

    stage = payload.get("stage")
    if stage not in Deal.Stage.values:
        return JsonResponse({"detail": "Unknown stage"}, status=400)

    deal.stage = stage
    deal.save(update_fields=["stage", "updated_at"])
    return JsonResponse({"id": deal.pk, "stage": deal.stage})
