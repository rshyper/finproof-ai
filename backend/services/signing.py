from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from backend.security import (
    canonical_json_bytes,
    sha256_hex,
    sign_hash_ed25519,
    verify_hash_ed25519,
)


def build_and_sign_report_payload(
    *,
    request_row: dict[str, Any],
    owner_user: dict[str, Any],
    reconciliation: dict[str, Any],
    included_categories: list[str],
    included_transaction_ids: list[str] | None,
    redact_descriptions: bool,
    expiry_hours: int,
    private_key_b64: str,
    public_key_b64: str,
) -> dict[str, Any]:
    """Build selective-disclosure report payload, compute SHA-256, and sign with Ed25519."""
    allowed_cats = {c.lower().strip() for c in included_categories}
    allowed_tx_ids = set(included_transaction_ids) if included_transaction_ids is not None else None

    all_included = reconciliation.get("included_transactions", []) or []
    disclosed_txs: list[dict[str, Any]] = []
    for tx in all_included:
        if tx["category"].lower() not in allowed_cats:
            continue
        if allowed_tx_ids is not None and tx["id"] not in allowed_tx_ids:
            continue
        disclosed_txs.append(
            {
                "id": tx["id"],
                "tx_date": tx["tx_date"],
                "category": tx["category"],
                "account_number_masked": tx.get("account_number_masked", "XXXX-0000"),
                "description": "[Redacted]" if redact_descriptions else tx["description"],
                "amount": round(float(tx["amount"]), 2),
                "reference_id": tx.get("reference_id", ""),
            }
        )

    period_months = max(int(reconciliation["period_months"]), 1)
    total_disclosed = round(sum(t["amount"] for t in disclosed_txs), 2)
    monthly_average = round(total_disclosed / period_months, 2)
    threshold_required = round(float(request_row["min_monthly_income"]), 2)
    threshold_passed = monthly_average >= threshold_required

    breakdown: dict[str, float] = {}
    for cat in ("salary", "freelance", "business"):
        if cat in allowed_cats:
            breakdown[cat] = round(
                sum(t["amount"] for t in disclosed_txs if t["category"] == cat) / period_months,
                2,
            )

    approved_at = datetime.now(timezone.utc)
    expires_at = approved_at + timedelta(hours=expiry_hours)
    omitted_count = len(reconciliation.get("redacted_transactions", []) or []) + (len(all_included) - len(disclosed_txs))

    report_payload: dict[str, Any] = {
        "schema_version": "1.0",
        "issuer": "FinProof AI",
        "request_id": request_row["id"],
        "purpose": request_row["purpose"],
        "owner_name": owner_user["full_name"],
        "period_months": period_months,
        "threshold_required": threshold_required,
        "monthly_average": monthly_average,
        "total_verified_income": total_disclosed,
        "threshold_passed": threshold_passed,
        "status_label": "PASSED" if threshold_passed else "NOT MET",
        "consistency_score": round(float(reconciliation.get("consistency_score", 0.0)), 2),
        "source_breakdown": breakdown,
        "disclosed_categories": sorted(allowed_cats),
        "descriptions_redacted": bool(redact_descriptions),
        "excluded_transfer_count": len(reconciliation.get("excluded_transfers", []) or []),
        "excluded_duplicate_count": len(reconciliation.get("excluded_duplicates", []) or []),
        "corroborated_invoice_count": len(reconciliation.get("invoice_matches", []) or []),
        "redacted_row_count": omitted_count,
        "ai_summary": reconciliation.get("ai_summary", ""),
        "supporting_transactions": disclosed_txs,
        "approved_at": approved_at.isoformat(),
        "expires_at": expires_at.isoformat(),
    }

    payload_hash = sha256_hex(canonical_json_bytes(report_payload))
    signature = sign_hash_ed25519(payload_hash, private_key_b64)

    return {
        "report_payload": report_payload,
        "payload_sha256": payload_hash,
        "signature_ed25519": signature,
        "signing_public_key": public_key_b64,
        "approved_at": approved_at.isoformat(),
        "expires_at": expires_at.isoformat(),
    }


def verify_signed_report(
    *,
    report_payload: dict[str, Any],
    signature_ed25519: str,
    signing_public_key: str,
    claimed_payload_sha256: str | None = None,
    trusted_public_key: str | None = None,
) -> dict[str, Any]:
    """Recompute canonical SHA-256 hash, verify issuer key trust, and verify Ed25519 signature."""
    recomputed_hash = sha256_hex(canonical_json_bytes(report_payload))
    hash_matches = True if not claimed_payload_sha256 else (recomputed_hash == claimed_payload_sha256.strip())
    is_trusted_key = True if not trusted_public_key else (signing_public_key.strip() == trusted_public_key.strip())
    sig_valid = verify_hash_ed25519(recomputed_hash, signature_ed25519, signing_public_key)

    valid = bool(hash_matches and sig_valid and is_trusted_key)
    if valid:
        verdict = "VALID_AUTHENTIC"
        message = "Digital signature verified. This report was signed by FinProof AI and has NOT been altered."
    elif not is_trusted_key:
        verdict = "UNTRUSTED_ISSUER_KEY"
        message = "INVALID: Signing public key does not match FinProof AI's official issuer key."
    elif not hash_matches:
        verdict = "TAMPERED_HASH_MISMATCH"
        message = "TAMPERED / INVALID: Report payload SHA-256 hash does not match the claimed fingerprint."
    else:
        verdict = "TAMPERED_INVALID_SIGNATURE"
        message = "TAMPERED / INVALID: Ed25519 signature verification failed — report contents were modified or key is invalid."

    return {
        "valid": valid,
        "verdict": verdict,
        "message": message,
        "recomputed_sha256": recomputed_hash,
        "hash_matches": hash_matches,
        "signature_valid": sig_valid,
        "is_trusted_issuer_key": is_trusted_key,
    }
