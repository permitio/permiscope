from datetime import date, datetime, timezone

from flask_login import UserMixin
from sqlalchemy.orm import validates
from werkzeug.security import check_password_hash, generate_password_hash

from .extensions import db, login_manager


def _now() -> datetime:
    return datetime.now(timezone.utc)


class Team(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    cost_center = db.Column(db.String(32), nullable=False)


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    name = db.Column(db.String(120), nullable=False)
    password_hash = db.Column(db.String(255))
    role = db.Column(db.String(20), nullable=False, default="employee")  # employee | manager | finance | admin
    team_id = db.Column(db.Integer, db.ForeignKey("team.id"), nullable=False)
    team = db.relationship("Team")

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)  # scrypt with a per-user salt

    def check_password(self, password: str) -> bool:
        return bool(self.password_hash) and check_password_hash(self.password_hash, password)

    def to_dict(self) -> dict:
        return {"id": self.id, "email": self.email, "name": self.name, "role": self.role, "team_id": self.team_id}


class Expense(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    owner_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    team_id = db.Column(db.Integer, db.ForeignKey("team.id"), nullable=False)
    merchant = db.Column(db.String(200))
    amount_cents = db.Column(db.Integer, nullable=False, default=0)
    currency = db.Column(db.String(3), nullable=False, default="USD")
    category = db.Column(db.String(32), nullable=False, default="other")
    incurred_on = db.Column(db.Date, nullable=False, default=date.today)
    description = db.Column(db.Text, nullable=False, default="")
    status = db.Column(db.String(16), nullable=False, default="draft")  # draft | submitted | approved | rejected | paid
    approved_by_id = db.Column(db.Integer, db.ForeignKey("user.id"))
    receipt_path = db.Column(db.String(500))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now, onupdate=_now)

    owner = db.relationship("User", foreign_keys=[owner_id])

    @validates("incurred_on")
    def _parse_date(self, _key, value):
        return date.fromisoformat(value) if isinstance(value, str) else value

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "owner": {"id": self.owner_id, "name": self.owner.name if self.owner else None},
            "team_id": self.team_id,
            "merchant": self.merchant,
            "amount_cents": self.amount_cents,
            "currency": self.currency,
            "category": self.category,
            "incurred_on": self.incurred_on.isoformat(),
            "description": self.description,
            "status": self.status,
            "has_receipt": bool(self.receipt_path),
        }


class AuditEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    actor_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)
    action = db.Column(db.String(40), nullable=False)
    target_type = db.Column(db.String(40), nullable=False)
    target_id = db.Column(db.Integer, nullable=False)
    details = db.Column(db.JSON, nullable=False, default=dict)
    ip_address = db.Column(db.String(45))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=_now)


@login_manager.user_loader
def load_user(user_id: str):
    return db.session.get(User, int(user_id))
