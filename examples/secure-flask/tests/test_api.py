import io

import jwt
import pytest
import requests
from werkzeug.security import generate_password_hash

from expenses import create_app
from expenses.config import Config
from expenses.extensions import db
from expenses.models import AuditEvent, Expense, Team, User

PASSWORD = "correct horse battery staple"
PASSWORD_HASH = generate_password_hash(PASSWORD)


class TestConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    # The test client talks plain HTTP.
    SESSION_COOKIE_SECURE = False
    REMEMBER_COOKIE_SECURE = False
    OPA_URL = "http://127.0.0.1:9"


@pytest.fixture
def app(tmp_path):
    app = create_app(TestConfig)
    app.config["RECEIPTS_DIR"] = str(tmp_path)
    with app.app_context():
        db.create_all()
        platform = Team(name="Platform", cost_center="ENG-42")
        sales = Team(name="Sales", cost_center="SLS-07")
        db.session.add_all([platform, sales])
        db.session.flush()
        people = [
            ("ada@acme.test", "Ada", "employee", platform),
            ("grace@acme.test", "Grace", "manager", platform),
            ("linus@acme.test", "Linus", "employee", sales),
            ("fran@acme.test", "Fran", "finance", sales),
            ("root@acme.test", "Root", "admin", platform),
        ]
        for email, name, role, team in people:
            db.session.add(User(email=email, name=name, role=role, team_id=team.id, password_hash=PASSWORD_HASH))
        db.session.commit()
    return app


@pytest.fixture
def client(app):
    with app.test_client() as client:
        yield client


def team_id(app, name):
    with app.app_context():
        return db.session.execute(db.select(Team.id).filter_by(name=name)).scalar_one()


def user_id(app, email):
    with app.app_context():
        return db.session.execute(db.select(User.id).filter_by(email=email)).scalar_one()


def csrf(client):
    return client.get("/auth/csrf").get_json()["csrf_token"]


def sign_in(client, email="ada@acme.test", password=PASSWORD):
    resp = client.post("/auth/login", json={"email": email, "password": password}, headers={"X-CSRFToken": csrf(client)})
    if resp.status_code == 200:
        client.environ_base["HTTP_X_CSRFTOKEN"] = resp.get_json()["csrf_token"]
    return resp


def sign_out(client):
    client.post("/auth/logout")
    client.environ_base.pop("HTTP_X_CSRFTOKEN", None)


def file_expense(client, **fields):
    body = {"merchant": "Blue Bottle", "amount_cents": 1250, "category": "meals", "incurred_on": "2026-10-02", **fields}
    resp = client.post("/api/expenses", json=body)
    assert resp.status_code == 201, resp.get_data(as_text=True)
    return resp.get_json()


# Happy paths


def test_sign_in(client):
    resp = sign_in(client)
    assert resp.status_code == 200
    assert resp.get_json()["user"]["email"] == "ada@acme.test"


def test_create_list_and_edit_expense(client):
    sign_in(client)
    expense_id = file_expense(client)["id"]

    edited = client.patch(f"/api/expenses/{expense_id}", json={"description": "Team coffee"})
    assert edited.get_json()["description"] == "Team coffee"

    listed = client.get("/api/expenses").get_json()
    assert [e["merchant"] for e in listed["expenses"]] == ["Blue Bottle"]
    assert listed["page"] == 1


def test_submitted_expenses_are_locked(client):
    sign_in(client)
    expense_id = file_expense(client)["id"]
    assert client.post(f"/api/expenses/{expense_id}/submit").get_json()["status"] == "submitted"
    assert client.patch(f"/api/expenses/{expense_id}", json={"amount_cents": 99}).status_code == 409


def test_a_decision_on_an_expense_cannot_be_undone_by_its_owner(app, client):
    sign_in(client)
    expense_id = file_expense(client)["id"]
    for status, expected in (("submitted", 409), ("approved", 409), ("rejected", 200)):
        with app.app_context():
            db.session.get(Expense, expense_id).status = status
            db.session.commit()
        assert client.post(f"/api/expenses/{expense_id}/submit").status_code == expected, status


def test_changes_are_audited(app, client):
    sign_in(client)
    expense_id = file_expense(client)["id"]
    client.post(f"/api/expenses/{expense_id}/submit")
    with app.app_context():
        actions = db.session.execute(db.select(AuditEvent.action).order_by(AuditEvent.id)).scalars().all()
    assert actions == ["auth.sign-in", "expense.create", "expense.submit"]


# Authentication


def test_wrong_password_is_unauthorized(client):
    assert sign_in(client, password="hunter2").status_code == 401


@pytest.mark.parametrize("path", ["/api/expenses", "/api/expenses/1", "/reports/teams/1/expenses"])
def test_anonymous_reads_are_unauthorized(client, path):
    assert client.get(path).status_code == 401


def test_anonymous_writes_are_unauthorized(client):
    headers = {"X-CSRFToken": csrf(client)}
    assert client.post("/api/expenses", json={"merchant": "Lyft"}, headers=headers).status_code == 401
    assert client.post("/admin/users/1/role", json={"role": "admin"}, headers=headers).status_code == 401


def test_writes_without_a_csrf_token_are_rejected(client):
    sign_in(client)
    client.environ_base.pop("HTTP_X_CSRFTOKEN")
    assert client.post("/api/expenses", json={"merchant": "Lyft"}).status_code == 400


def test_login_is_rate_limited(client):
    statuses = [sign_in(client, password="wrong").status_code for _ in range(6)]
    assert statuses == [401] * 5 + [429]


@pytest.mark.parametrize("alg,key", [("none", None), ("HS256", "a-secret-an-attacker-guessed-or-leaked")])
def test_sso_rejects_forged_tokens(client, alg, key):
    forged = jwt.encode({"email": "root@acme.test", "email_verified": True}, key, algorithm=alg)
    resp = client.post("/auth/sso/session", json={"id_token": forged}, headers={"X-CSRFToken": csrf(client)})
    assert resp.status_code == 401


# Ownership


def test_expenses_are_private_to_their_owner(client):
    sign_in(client, "linus@acme.test")
    expense_id = file_expense(client, merchant="Hotel Zetta")["id"]
    sign_out(client)

    sign_in(client, "ada@acme.test")
    assert client.get(f"/api/expenses/{expense_id}").status_code == 404
    assert client.patch(f"/api/expenses/{expense_id}", json={"amount_cents": 1}).status_code == 404
    assert client.post(f"/api/expenses/{expense_id}/submit").status_code == 404
    receipt = {"receipt": (io.BytesIO(b"%PDF-1.7"), "r.pdf")}
    assert client.post(f"/api/expenses/{expense_id}/receipt", data=receipt).status_code == 404
    assert client.get("/api/expenses").get_json()["expenses"] == []


def test_server_decides_owner_team_and_status(app, client):
    sign_in(client)
    other = user_id(app, "linus@acme.test")
    created = file_expense(client, owner_id=other, team_id=999, status="approved", approved_by_id=other)
    assert created["owner"]["id"] == user_id(app, "ada@acme.test")
    assert created["team_id"] == team_id(app, "Platform")
    assert created["status"] == "draft"


def test_receipts_must_be_documents(client):
    sign_in(client)
    expense_id = file_expense(client)["id"]
    upload = {"receipt": (io.BytesIO(b"#!/bin/sh"), "receipt.sh")}
    assert client.post(f"/api/expenses/{expense_id}/receipt", data=upload).status_code == 400


# Roles


def test_only_admins_change_roles(app, client):
    ada = user_id(app, "ada@acme.test")
    sign_in(client, "grace@acme.test")
    assert client.post(f"/admin/users/{ada}/role", json={"role": "admin"}).status_code == 403
    sign_out(client)

    sign_in(client, "root@acme.test")
    resp = client.post(f"/admin/users/{ada}/role", json={"role": "manager"})
    assert resp.status_code == 200
    assert resp.get_json()["role"] == "manager"
    assert client.post(f"/admin/users/{ada}/role", json={"role": "owner"}).status_code == 400


def test_team_reports_are_forbidden_to_employees(app, client):
    sign_in(client)
    assert client.get(f"/reports/teams/{team_id(app, 'Platform')}/expenses").status_code == 403


def test_managers_see_only_their_own_team(app, client):
    sign_in(client, "grace@acme.test")
    assert client.get(f"/reports/teams/{team_id(app, 'Platform')}/expenses").status_code == 200
    assert client.get(f"/reports/teams/{team_id(app, 'Sales')}/expenses").status_code == 403


def test_finance_sees_every_team(app, client):
    sign_in(client, "fran@acme.test")
    resp = client.get(f"/reports/teams/{team_id(app, 'Platform')}/expenses?month=2026-10")
    assert resp.status_code == 200
    assert client.get(f"/reports/teams/{team_id(app, 'Platform')}/expenses?month=October").status_code == 400


# Approvals


def submitted_expense(client):
    sign_in(client)
    expense_id = file_expense(client)["id"]
    client.post(f"/api/expenses/{expense_id}/submit")
    sign_out(client)
    return expense_id


def test_approval_follows_the_policy(client, monkeypatch):
    expense_id = submitted_expense(client)

    class Allow:
        def raise_for_status(self):
            pass

        def json(self):
            return {"result": True}

    monkeypatch.setattr("expenses.policy.requests.post", lambda *a, **kw: Allow())
    sign_in(client, "grace@acme.test")
    resp = client.post(f"/api/expenses/{expense_id}/approve")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "approved"


def test_approval_is_forbidden_when_the_policy_is_unreachable(client, monkeypatch):
    expense_id = submitted_expense(client)

    def unreachable(*args, **kwargs):
        raise requests.ConnectionError("OPA is down")

    monkeypatch.setattr("expenses.policy.requests.post", unreachable)
    sign_in(client, "grace@acme.test")
    assert client.post(f"/api/expenses/{expense_id}/approve").status_code == 403
