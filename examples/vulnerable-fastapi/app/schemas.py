"""Pydantic request and response models."""

from __future__ import annotations

from datetime import date, datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class PartnerAssertion(BaseModel):
    assertion: str


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    full_name: str
    phone: str | None = None
    role: str
    org_id: int
    is_active: bool


class RoleUpdate(BaseModel):
    role: str = Field(min_length=1, max_length=32)


class OrgOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    slug: str


class PatientCreate(BaseModel):
    mrn: str = Field(min_length=1, max_length=32)
    first_name: str = Field(min_length=1, max_length=100)
    last_name: str = Field(min_length=1, max_length=100)
    date_of_birth: date
    email: EmailStr | None = None
    phone: str | None = Field(default=None, max_length=32)


class PatientOut(PatientCreate):
    model_config = ConfigDict(from_attributes=True)

    id: int
    org_id: int


class RecordCreate(BaseModel):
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


class LabOrderCreate(BaseModel):
    tests: list[str] = Field(min_length=1, max_length=20)


class LabOrderOut(BaseModel):
    reference: str
    status: str


class LabResultIn(BaseModel):
    mrn: str
    test_name: str
    summary: str
    ordering_provider_id: int
    resulted_at: datetime
