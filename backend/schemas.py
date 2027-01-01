from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


UserRole = Literal["owner", "verifier", "admin"]
PublicRegisterRole = Literal["owner", "verifier"]
DocType = Literal["bank_statement", "salary_slip", "invoice"]


# -----------------------------------------------------------------------------
# Auth Schemas
# -----------------------------------------------------------------------------
class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=254)
    full_name: str = Field(..., min_length=2, max_length=120)
    password: str = Field(..., min_length=8, max_length=72)
    role: PublicRegisterRole
    organization: str = Field(default="", max_length=120)


class LoginRequest(BaseModel):
    email: str
    password: str


class UserPublic(BaseModel):
    id: str
    email: str
    full_name: str
    role: UserRole
    organization: str = ""
    is_active: bool = True
    created_at: str | None = None


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: datetime
    user: UserPublic


# -----------------------------------------------------------------------------
# Verification Requests
# -----------------------------------------------------------------------------
class CreateVerificationRequest(BaseModel):
    owner_email: str = Field(..., min_length=5, max_length=254)
    purpose: str = Field(..., min_length=3, max_length=200)
    min_monthly_income: float = Field(..., gt=0)
    period_months: int = Field(default=6, ge=1, le=36)
    notes: str = Field(default="", max_length=1000)


class VerificationRequestOut(BaseModel):
    id: str
    verifier_id: str
    owner_id: str | None = None
    owner_email: str
    purpose: str
    min_monthly_income: float
    period_months: int
    notes: str = ""
    status: str
    expires_at: str | None = None
    created_at: str | None = None
    updated_at: str | None = None


class RejectRequestBody(BaseModel):
    reason: str = Field(default="Declined by Document Owner", max_length=300)


# -----------------------------------------------------------------------------
# Documents & Transactions
# -----------------------------------------------------------------------------
class DocumentOut(BaseModel):
    id: str
    owner_id: str
    request_id: str | None = None
    filename: str
    doc_type: DocType
    account_label: str = ""
    account_number_masked: str = ""
    file_sha256: str
    size_bytes: int
    extraction_status: str
    extraction_method: str = ""
    extracted_row_count: int = 0
    uploaded_at: str | None = None


# -----------------------------------------------------------------------------
# Reconciliation & Selective Disclosure Approval
# -----------------------------------------------------------------------------
class RunReconciliationRequest(BaseModel):
    request_id: str
    document_ids: list[str] = Field(default_factory=list)
    use_gemini: bool = True


class ApproveReportRequest(BaseModel):
    reconciliation_id: str
    included_categories: list[str] = Field(default_factory=lambda: ["salary", "freelance", "business"])
    included_transaction_ids: list[str] | None = None
    redact_descriptions: bool = False
    expiry_hours: int = Field(default=168, ge=1, le=720)


# -----------------------------------------------------------------------------
# Signature Verification
# -----------------------------------------------------------------------------
class VerifySignatureBody(BaseModel):
    report_payload: dict[str, Any]
    signature_ed25519: str
    signing_public_key: str | None = None
    claimed_payload_sha256: str | None = None
