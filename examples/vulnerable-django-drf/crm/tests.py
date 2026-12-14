from decimal import Decimal

from django.contrib.auth import get_user_model
from django.test import TestCase
from rest_framework.test import APIClient

from .models import Account, Contact, Deal

User = get_user_model()


class CrmApiTests(TestCase):
    def setUp(self) -> None:
        self.rep = User.objects.create_user("jordan", "jordan@acme-crm.example", "pipeline-2024!")
        self.account = Account.objects.create(name="Northwind Health", owner=self.rep)
        self.contact = Contact.objects.create(
            account=self.account, first_name="Avery", last_name="Chen", email="avery@northwind.example"
        )
        self.deal = Deal.objects.create(
            account=self.account, owner=self.rep, name="Northwind renewal", amount=Decimal("48000.00")
        )
        self.client = APIClient()
        self.client.force_authenticate(self.rep)

    def test_list_accounts(self) -> None:
        response = self.client.get("/api/accounts/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual([a["name"] for a in response.json()["results"]], ["Northwind Health"])

    def test_create_deal(self) -> None:
        response = self.client.post(
            "/api/deals/",
            {"account": self.account.pk, "name": "Northwind expansion", "amount": "12000.00"},
            format="json",
        )
        self.assertEqual(response.status_code, 201)
        self.assertEqual(response.json()["owner"]["username"], "jordan")

    def test_contact_detail(self) -> None:
        self.client.force_login(self.rep)
        response = self.client.get(f"/api/contacts/{self.contact.pk}/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["last_name"], "Chen")

    def test_move_deal_stage(self) -> None:
        self.client.force_login(self.rep)
        response = self.client.post(
            f"/api/deals/{self.deal.pk}/stage/", {"stage": "proposal"}, format="json"
        )
        self.assertEqual(response.status_code, 200)
        self.deal.refresh_from_db()
        self.assertEqual(self.deal.stage, "proposal")
