from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status

from backend.db import SupabaseRepository, get_repo
from backend.schemas import CreateVerificationRequest, RejectRequestBody
from backend.security import require_roles

router = APIRouter(prefix="/api/requests", tags=["Verification Requests"])


@router.post("", status_code=status.HTTP_201_CREATED)
def create_verification_request(
    body: CreateVerificationRequest,
    user: dict = Depends(require_roles("verifier")),
    repo: SupabaseRepository = Depends(get_repo),
) -> dict:
    owner_email = body.owner_email.strip().lower()
    owner_row = repo.get_user_by_email(owner_email)
    owner_id = owner_row["id"] if owner_row and owner_row["role"] == "owner" else None

    req_row = repo.create_request(
        {
            "verifier_id": user["id"],
            "owner_id": owner_id,
            "owner_email": owner_email,
            "purpose": body.purpose.strip(),
            "min_monthly_income": round(float(body.min_monthly_income), 2),
            "period_months": int(body.period_months),
            "notes": body.notes.strip(),
            "status": "pending",
        }
    )

    repo.append_audit(
        actor_id=user["id"],
        actor_role=user["role"],
        action="request.created",
        resource_type="verification_request",
        resource_id=req_row["id"],
        metadata={
            "purpose": req_row["purpose"],
            "period_months": req_row["period_months"],
        },
    )
    return req_row


@router.get("/owner")
def list_owner_requests(
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
) -> list[dict]:
    rows = repo.list_requests_for_owner(user["id"], user["email"])
    # Bind owner_id retroactively if request was created before owner registered
    for r in rows:
        if not r.get("owner_id"):
            repo.update_request(r["id"], {"owner_id": user["id"]})
            r["owner_id"] = user["id"]
    return rows


@router.get("/verifier")
def list_verifier_requests(
    user: dict = Depends(require_roles("verifier")),
    repo: SupabaseRepository = Depends(get_repo),
) -> list[dict]:
    return repo.list_requests_for_verifier(user["id"])


@router.post("/{request_id}/reject")
def reject_request(
    request_id: str,
    body: RejectRequestBody,
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
) -> dict:
    req_row = repo.get_request(request_id)
    if not req_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Request not found.")
    if req_row.get("owner_id") != user["id"] and req_row["owner_email"].lower() != user["email"].lower():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized for this request.")

    updated = repo.update_request(
        request_id,
        {
            "owner_id": user["id"],
            "status": "rejected",
            "notes": f"{req_row.get('notes', '')}\n[Rejected]: {body.reason}".strip(),
        },
    )
    repo.append_audit(
        actor_id=user["id"],
        actor_role=user["role"],
        action="request.rejected",
        resource_type="verification_request",
        resource_id=request_id,
        metadata={"timestamp": datetime.now(timezone.utc).isoformat()},
    )
    return updated
