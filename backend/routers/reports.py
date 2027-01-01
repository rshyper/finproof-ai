from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import Response

from backend.config import Settings, get_settings
from backend.db import SupabaseRepository, get_repo
from backend.schemas import VerifySignatureBody
from backend.security import decrypt_aes_gcm, require_roles, sha256_hex
from backend.services.signing import verify_signed_report

router = APIRouter(prefix="/api/reports", tags=["Signed Verification Reports"])


def _safe_report(row: dict) -> dict:
    return {
        k: v
        for k, v in row.items()
        if k not in ("redacted_pdf_storage_path", "redacted_pdf_nonce", "access_token_hash")
    }


def _check_access_window(report_row: dict) -> None:
    if report_row.get("is_revoked"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access revoked by Document Owner.",
        )
    exp_raw = report_row.get("expires_at")
    if exp_raw:
        exp_dt = datetime.fromisoformat(str(exp_raw).replace("Z", "+00:00"))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if datetime.now(timezone.utc) > exp_dt:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This verification report link has expired.",
            )


@router.get("/owner")
def list_owner_reports(
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
) -> list[dict]:
    return [_safe_report(r) for r in repo.list_reports_for_owner(user["id"])]


@router.get("/verifier")
def list_verifier_reports(
    user: dict = Depends(require_roles("verifier")),
    repo: SupabaseRepository = Depends(get_repo),
) -> list[dict]:
    rows = repo.list_reports_for_verifier(user["id"])
    output: list[dict] = []
    for r in rows:
        item = _safe_report(r)
        # Hide payload details if revoked/expired while letting Verifier see status
        try:
            _check_access_window(r)
            item["access_status"] = "active"
        except HTTPException as exc:
            item["access_status"] = "revoked" if r.get("is_revoked") else "expired"
            item["access_message"] = exc.detail
            item["report_payload"] = {}
        output.append(item)
    return output


@router.get("/shared/{access_token}")
def get_shared_report_by_token(
    access_token: str,
    repo: SupabaseRepository = Depends(get_repo),
) -> dict:
    token_hash = sha256_hex(access_token)
    report_row = repo.get_report_by_token_hash(token_hash)
    if not report_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Invalid share token.")
    _check_access_window(report_row)

    repo.append_audit(
        actor_id=None,
        actor_role="share_link",
        action="report.viewed_via_link",
        resource_type="verification_report",
        resource_id=report_row["id"],
    )
    return _safe_report(report_row)


@router.get("/{report_id}")
def get_report_detail(
    report_id: str,
    user: dict = Depends(require_roles("owner", "verifier")),
    repo: SupabaseRepository = Depends(get_repo),
) -> dict:
    report_row = repo.get_report(report_id)
    if not report_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    if user["role"] == "owner" and report_row["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized.")
    if user["role"] == "verifier":
        if report_row["verifier_id"] != user["id"]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized.")
        _check_access_window(report_row)

    repo.append_audit(
        actor_id=user["id"],
        actor_role=user["role"],
        action="report.viewed",
        resource_type="verification_report",
        resource_id=report_id,
    )
    return _safe_report(report_row)


@router.get("/{report_id}/pdf")
def download_signed_redacted_pdf(
    report_id: str,
    user: dict = Depends(require_roles("owner", "verifier")),
    repo: SupabaseRepository = Depends(get_repo),
    settings: Settings = Depends(get_settings),
) -> Response:
    report_row = repo.get_report(report_id)
    if not report_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    if user["role"] == "owner" and report_row["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized.")
    if user["role"] == "verifier":
        if report_row["verifier_id"] != user["id"]:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not authorized.")
        _check_access_window(report_row)

    ciphertext = repo.download_encrypted_blob(report_row["redacted_pdf_storage_path"])
    aad = f"{report_row['owner_id']}:{report_row['id']}".encode("utf-8")
    pdf_bytes = decrypt_aes_gcm(ciphertext, report_row["redacted_pdf_nonce"], settings.aes_master_key, aad=aad)

    repo.append_audit(
        actor_id=user["id"],
        actor_role=user["role"],
        action="report.pdf_downloaded",
        resource_type="verification_report",
        resource_id=report_id,
    )
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="finproof_report_{report_id[:8]}.pdf"'},
    )


@router.post("/{report_id}/revoke")
def revoke_report(
    report_id: str,
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
) -> dict:
    report_row = repo.get_report(report_id)
    if not report_row or report_row["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")

    updated = repo.update_report(
        report_id,
        {
            "is_revoked": True,
            "revoked_at": datetime.now(timezone.utc).isoformat(),
        },
    )
    repo.update_request(report_row["request_id"], {"status": "revoked"})
    repo.append_audit(
        actor_id=user["id"],
        actor_role=user["role"],
        action="report.revoked",
        resource_type="verification_report",
        resource_id=report_id,
    )
    return _safe_report(updated)


@router.post("/verify-signature")
def verify_report_signature_endpoint(
    body: VerifySignatureBody,
    settings: Settings = Depends(get_settings),
) -> dict:
    pub_key = (body.signing_public_key or settings.ed25519_public_key).strip()
    return verify_signed_report(
        report_payload=body.report_payload,
        signature_ed25519=body.signature_ed25519.strip(),
        signing_public_key=pub_key,
        claimed_payload_sha256=body.claimed_payload_sha256,
        trusted_public_key=settings.ed25519_public_key,
    )
