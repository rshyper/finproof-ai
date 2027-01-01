from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, status

from backend.config import Settings, get_settings
from backend.db import SupabaseRepository, get_repo
from backend.schemas import ApproveReportRequest, RunReconciliationRequest
from backend.security import (
    encrypt_aes_gcm,
    generate_access_token,
    require_roles,
    sha256_hex,
)
from backend.services.analyzer import detect_income_anomalies, generate_plain_english_summary
from backend.services.reconciler import reconcile_transactions
from backend.services.redactor import generate_redacted_verification_pdf
from backend.services.signing import build_and_sign_report_payload

router = APIRouter(prefix="/api/reconciliation", tags=["Reconciliation & Approval (Owner Only)"])


@router.post("/run")
def run_reconciliation(
    body: RunReconciliationRequest,
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
    settings: Settings = Depends(get_settings),
) -> dict:
    req_row = repo.get_request(body.request_id)
    if not req_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Verification request not found.")
    if req_row.get("owner_id") != user["id"] and req_row["owner_email"].lower() != user["email"].lower():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized for this request.")

    all_owner_docs = repo.list_documents_for_owner(user["id"])
    if body.document_ids:
        selected_docs = [d for d in all_owner_docs if d["id"] in set(body.document_ids)]
    else:
        selected_docs = all_owner_docs

    if not selected_docs:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No documents uploaded yet. Upload bank statements, salary slips, or invoices first.",
        )

    docs_by_id = {d["id"]: d for d in selected_docs}
    txs = repo.list_transactions_for_documents(user["id"], list(docs_by_id.keys()))

    rec = reconcile_transactions(
        transactions=txs,
        documents_by_id=docs_by_id,
        period_months=int(req_row["period_months"]),
        min_monthly_income=float(req_row["min_monthly_income"]),
    )

    anomalies, anom_flags = detect_income_anomalies(rec["included_transactions"])
    rec["anomalies"] = anomalies

    ai_summary, ai_provider = generate_plain_english_summary(
        result=rec,
        gemini_api_key=settings.gemini_api_key,
        gemini_model=settings.gemini_model,
        use_gemini=body.use_gemini,
    )

    # Merge transaction classification & anomaly updates back to Supabase
    merged_updates = dict(rec["tx_updates"])
    for tx_id, flags in anom_flags.items():
        merged_updates.setdefault(tx_id, {}).update(flags)
    repo.update_transactions_bulk(merged_updates)

    rec_row = repo.create_reconciliation(
        {
            "owner_id": user["id"],
            "request_id": req_row["id"],
            "period_months": rec["period_months"],
            "monthly_average": rec["monthly_average"],
            "total_verified_income": rec["total_verified_income"],
            "threshold_required": rec["threshold_required"],
            "threshold_passed": rec["threshold_passed"],
            "consistency_score": rec["consistency_score"],
            "source_breakdown": rec["source_breakdown"],
            "monthly_series": rec["monthly_series"],
            "excluded_duplicates": rec["excluded_duplicates"],
            "excluded_transfers": rec["excluded_transfers"],
            "invoice_matches": rec["invoice_matches"],
            "included_transactions": rec["included_transactions"],
            "redacted_transactions": rec["redacted_transactions"],
            "anomalies": anomalies,
            "ai_summary": ai_summary,
            "ai_provider": ai_provider,
        }
    )

    repo.update_request(req_row["id"], {"owner_id": user["id"], "status": "in_review"})
    repo.append_audit(
        actor_id=user["id"],
        actor_role=user["role"],
        action="reconciliation.completed",
        resource_type="reconciliation",
        resource_id=rec_row["id"],
        metadata={
            "request_id": req_row["id"],
            "document_count": len(selected_docs),
            "threshold_passed": rec["threshold_passed"],
            "excluded_transfers": len(rec["excluded_transfers"]),
            "excluded_duplicates": len(rec["excluded_duplicates"]),
            "ai_provider": ai_provider,
        },
    )
    return rec_row


@router.get("/mine")
def list_my_reconciliations(
    request_id: str | None = None,
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
) -> list[dict]:
    return repo.list_reconciliations_for_owner(user["id"], request_id=request_id)


@router.post("/approve", status_code=status.HTTP_201_CREATED)
def approve_and_sign_report(
    body: ApproveReportRequest,
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
    settings: Settings = Depends(get_settings),
) -> dict:
    rec_row = repo.get_reconciliation(body.reconciliation_id)
    if not rec_row or rec_row["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Reconciliation run not found.")

    req_row = repo.get_request(rec_row["request_id"])
    if not req_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Verification request not found.")

    owner_row = repo.get_user_by_id(user["id"]) or user
    signed = build_and_sign_report_payload(
        request_row=req_row,
        owner_user=owner_row,
        reconciliation=rec_row,
        included_categories=body.included_categories,
        included_transaction_ids=body.included_transaction_ids,
        redact_descriptions=body.redact_descriptions,
        expiry_hours=body.expiry_hours,
        private_key_b64=settings.ed25519_private_key,
        public_key_b64=settings.ed25519_public_key,
    )

    pdf_bytes = generate_redacted_verification_pdf(
        report_payload=signed["report_payload"],
        payload_sha256=signed["payload_sha256"],
        signature_ed25519=signed["signature_ed25519"],
        redact_descriptions=body.redact_descriptions,
    )

    # Encrypt the generated redacted PDF at rest in Supabase Private Storage
    report_id = str(uuid.uuid4())
    storage_path = f"reports/{user['id']}/{report_id}.pdf.enc"
    aad = f"{user['id']}:{report_id}".encode("utf-8")
    ciphertext, nonce_b64 = encrypt_aes_gcm(pdf_bytes, settings.aes_master_key, aad=aad)
    repo.upload_encrypted_blob(storage_path, ciphertext)

    raw_access_token, token_hash = generate_access_token()

    report_row = repo.create_report(
        {
            "id": report_id,
            "request_id": req_row["id"],
            "reconciliation_id": rec_row["id"],
            "owner_id": user["id"],
            "verifier_id": req_row["verifier_id"],
            "report_payload": signed["report_payload"],
            "payload_sha256": signed["payload_sha256"],
            "signature_ed25519": signed["signature_ed25519"],
            "signing_public_key": signed["signing_public_key"],
            "redacted_pdf_storage_path": storage_path,
            "redacted_pdf_nonce": nonce_b64,
            "redacted_pdf_sha256": sha256_hex(pdf_bytes),
            "access_token_hash": token_hash,
            "expires_at": signed["expires_at"],
            "is_revoked": False,
        }
    )

    repo.update_request(
        req_row["id"],
        {"status": "approved", "expires_at": signed["expires_at"]},
    )

    repo.append_audit(
        actor_id=user["id"],
        actor_role=user["role"],
        action="report.approved_and_signed",
        resource_type="verification_report",
        resource_id=report_row["id"],
        metadata={
            "request_id": req_row["id"],
            "payload_sha256": signed["payload_sha256"][:16],
            "disclosed_categories": body.included_categories,
            "expiry_hours": body.expiry_hours,
        },
    )

    safe_report = {
        k: v
        for k, v in report_row.items()
        if k not in ("redacted_pdf_storage_path", "redacted_pdf_nonce", "access_token_hash")
    }
    return {
        "report": safe_report,
        "share_access_token": raw_access_token,
    }
