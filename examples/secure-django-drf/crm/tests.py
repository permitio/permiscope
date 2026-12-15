from decimal import Decimal

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase
from rest_framework.test import APIClient

from .models import Account, AuditEvent, Contact, Deal

User = get_user_model()


class CrmApiTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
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
        self.assertNotIn("password", response.json()["owner"])
        self.assertTrue(AuditEvent.objects.filter(action="create", object_type="deal").exists())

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


class CrmAccessControlTests(TestCase):
    """Another rep's records must be invisible, and anonymous callers must be refused."""

    def setUp(self) -> None:
        owner = User.objects.create_user("jordan", "jordan@acme-crm.example", "pipeline-2024!")
        self.other = User.objects.create_user("riley", "riley@acme-crm.example", "forecast-2024!")
        self.account = Account.objects.create(name="Northwind Health", owner=owner)
        self.contact = Contact.objects.create(account=self.account, first_name="Avery", last_name="Chen")
        self.deal = Deal.objects.create(
            account=self.account, owner=owner, name="Northwind renewal", amount=Decimal("48000.00")
        )
        self.client = APIClient()

    def test_anonymous_api_calls_are_forbidden(self) -> None:
        for url in ("/api/accounts/", "/api/deals/", "/api/me/"):
            with self.subTest(url=url):
                self.assertEqual(self.client.get(url).status_code, 403)

    def test_other_reps_deal_is_not_found(self) -> None:
        self.client.force_authenticate(self.other)
        self.assertEqual(self.client.get(f"/api/deals/{self.deal.pk}/").status_code, 404)
        self.assertEqual(self.client.delete(f"/api/deals/{self.deal.pk}/").status_code, 404)
        self.assertTrue(Deal.objects.filter(pk=self.deal.pk).exists())

    def test_other_reps_contact_is_not_found(self) -> None:
        self.client.force_login(self.other)
        self.assertEqual(self.client.get(f"/api/contacts/{self.contact.pk}/").status_code, 404)

    def test_deal_cannot_be_attached_to_another_reps_account(self) -> None:
        self.client.force_authenticate(self.other)
        response = self.client.post(
            "/api/deals/", {"account": self.account.pk, "name": "Poached", "amount": "1.00"}, format="json"
        )
        self.assertEqual(response.status_code, 400)

    def test_stage_change_requires_csrf_token(self) -> None:
        csrf_client = APIClient(enforce_csrf_checks=True)
        csrf_client.force_login(self.other)
        response = csrf_client.post(f"/api/deals/{self.deal.pk}/stage/", {"stage": "won"}, format="json")
        self.assertEqual(response.status_code, 403)

    def test_token_attempts_are_limited_per_address(self) -> None:
        wrong = {"username": "jordan", "password": "wrong"}
        for attempt in range(5):
            response = APIClient().post("/api/auth/token/", wrong, HTTP_X_FORWARDED_FOR=f"203.0.113.{attempt}")
            self.assertEqual(response.status_code, 400)

        right = {"username": "jordan", "password": "pipeline-2024!"}
        response = APIClient().post("/api/auth/token/", right, HTTP_X_FORWARDED_FOR="203.0.113.99")
        self.assertEqual(response.status_code, 429)
