import json

from django.contrib.auth.decorators import login_required
from django.http import HttpRequest, JsonResponse
from django.shortcuts import get_object_or_404
from django.views.decorators.http import require_GET
from rest_framework import viewsets
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response

from .audit import record_audit
from .models import Account, Contact, Deal
from .serializers import AccountSerializer, DealSerializer, UserSerializer


class OwnedAuditedViewSet(viewsets.ModelViewSet):
    """CRUD on the signed-in rep's own records; every change is written to the audit log."""

    permission_classes = [IsAuthenticated]

    def perform_create(self, serializer):
        obj = serializer.save(owner=self.request.user)
        record_audit(self.request, "create", obj)

    def perform_update(self, serializer):
        obj = serializer.save()
        record_audit(self.request, "update", obj, fields=sorted(serializer.validated_data))

    def perform_destroy(self, instance):
        record_audit(self.request, "delete", instance)
        instance.delete()


class AccountViewSet(OwnedAuditedViewSet):
    """Accounts owned by the signed-in sales rep."""

    serializer_class = AccountSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return (
            Account.objects.filter(owner=self.request.user)
            .prefetch_related("contacts")
            .order_by("name")
        )


class DealViewSet(OwnedAuditedViewSet):
    """Pipeline deals owned by the signed-in sales rep."""

    serializer_class = DealSerializer
    permission_classes = [IsAuthenticated]

    def get_queryset(self):
        return Deal.objects.filter(owner=self.request.user).select_related("account")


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
    contact = get_object_or_404(Contact, pk=pk, account__owner=request.user)
    return JsonResponse(_contact_payload(contact))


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

    previous = deal.stage
    deal.stage = stage
    deal.save(update_fields=["stage", "updated_at"])
    record_audit(request, "move-stage", deal, previous=previous, stage=stage)
    return JsonResponse({"id": deal.pk, "stage": deal.stage})
