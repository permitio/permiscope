"""Pydantic request and response models.

Request models forbid unknown fields so clients cannot smuggle extra attributes
(``role``, ``org_id``, ``owner_id``) into writes.
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field

Role = Literal["clinician", "billing", "admin"]


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(RequestModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


class PartnerAssertion(RequestModel):
    assertion: str = Field(min_length=1, max_length=8192)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    full_name: str
    phone: str | None = None
    role: str
    org_id: int
    is_active: bool


class UserUpdate(RequestModel):
    full_name: str | None = Field(default=None, min_length=1, max_length=200)
    phone: str | None = Field(default=None, max_length=32)


class RoleUpdate(RequestModel):
    role: Role


class OrgOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    slug: str


class PatientCreate(RequestModel):
    mrn: str = Field(min_length=1, max_length=32)
    first_name: str = Field(min_length=1, max_length=100)
    last_name: str = Field(min_length=1, max_length=100)
    date_of_birth: date
    email: EmailStr | None = None
    phone: str | None = Field(default=None, max_length=32)


class PatientOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    org_id: int
    mrn: str
    first_name: str
    last_name: str
    date_of_birth: date
    email: EmailStr | None = None
    phone: str | None = None


class RecordCreate(RequestModel):
    patient_id: int
    title: str = Field(min_length=1, max_length=200)
    record_type: str = Field(default="visit_note", max_length=32)
    diagnosis: str | None = None
    notes: str = ""


class RecordOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    patient_id: int
    owner_id: int
    org_id: int
    title: str
    record_type: str
    diagnosis: str | None
    notes: str
    attachment_key: str | None
    created_at: datetime


class LabOrderCreate(RequestModel):
    tests: list[str] = Field(min_length=1, max_length=20)


class LabOrderOut(BaseModel):
    reference: str
    status: str


class LabResultIn(RequestModel):
    mrn: str
    test_name: str
    summary: str
    ordering_provider_id: int
    resulted_at: datetime
