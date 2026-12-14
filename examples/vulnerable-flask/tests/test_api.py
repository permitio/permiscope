import pytest

from expenses import create_app
from expenses.config import Config
from expenses.extensions import db
from expenses.models import Team, User

PASSWORD = "correct horse battery staple"


class TestConfig(Config):
    TESTING = True
    SQLALCHEMY_DATABASE_URI = "sqlite://"


@pytest.fixture
def client():
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        team = Team(name="Platform", cost_center="ENG-42")
        db.session.add(team)
        db.session.flush()
        ada = User(email="ada@acme.test", name="Ada", team_id=team.id)
        ada.set_password(PASSWORD)
        db.session.add(ada)
        db.session.commit()
    with app.test_client() as client:
        yield client


def sign_in(client):
    return client.post("/auth/login", json={"email": "ada@acme.test", "password": PASSWORD})


def test_sign_in(client):
    assert sign_in(client).status_code == 200


def test_create_list_and_edit_expense(client):
    sign_in(client)
    created = client.post(
        "/api/expenses",
        json={"merchant": "Blue Bottle", "amount_cents": 1250, "category": "meals", "incurred_on": "2026-10-02"},
    )
    assert created.status_code == 201
    expense_id = created.get_json()["id"]

    edited = client.patch(f"/api/expenses/{expense_id}", json={"description": "Team coffee"})
    assert edited.get_json()["description"] == "Team coffee"

    listed = client.get("/api/expenses").get_json()["expenses"]
    assert [e["merchant"] for e in listed] == ["Blue Bottle"]


def test_submit_expense(client):
    sign_in(client)
    expense_id = client.post("/api/expenses", json={"merchant": "Lyft", "amount_cents": 2300}).get_json()["id"]
    assert client.post(f"/api/expenses/{expense_id}/submit").get_json()["status"] == "submitted"
