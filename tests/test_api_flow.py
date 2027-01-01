from __future__ import annotations

import copy
from pathlib import Path

from fastapi.testclient import TestClient

from backend.security import hash_password
from scripts.generate_demo_data import generate_all


def _register(client: TestClient, email: str, name: str, role: str) -> dict:
    resp = client.post(
        "/api/auth/register",
        json={"email": email, "full_name": name, "password": "Password123!", "role": role},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _provision_and_login_admin(client: TestClient, fake_repo, email: str, name: str) -> dict:
    fake_repo.create_user(
        {
            "email": email,
            "full_name": name,
            "password_hash": hash_password("AdminPass123!"),
            "role": "admin",
            "organization": "FinProof Security",
            "is_active": True,
        }
    )
    resp = client.post("/api/auth/admin-login", json={"email": email, "password": "AdminPass123!"})
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_end_to_end_rental_verification_flow(api_client: TestClient, fake_repo, tmp_path: Path) -> None:
    # Generate real demo PDFs into pytest temp dir
    pdf_paths = generate_all(out_dir=tmp_path)
    pdf_by_name = {p.name: p.read_bytes() for p in pdf_paths}

    owner = _register(api_client, "aarav@example.com", "Aarav Sharma", "owner")
    verifier = _register(api_client, "landlord@example.com", "Maya Landlord", "verifier")
    admin = _provision_and_login_admin(api_client, fake_repo, "admin@example.com", "System Admin")

    ow_h = {"Authorization": f"Bearer {owner['access_token']}"}
    vr_h = {"Authorization": f"Bearer {verifier['access_token']}"}
    ad_h = {"Authorization": f"Bearer {admin['access_token']}"}

    # 1. Verifier submits rental income verification request (₹50,000/mo, 6 months)
    req_resp = api_client.post(
        "/api/requests",
        headers=vr_h,
        json={
            "owner_email": "aarav@example.com",
            "purpose": "Rental income verification",
            "min_monthly_income": 50000.0,
            "period_months": 6,
            "notes": "2BHK lease",
        },
    )
    assert req_resp.status_code == 201, req_resp.text
    request_id = req_resp.json()["id"]

    # 2. Owner uploads all 4 demo PDFs (AES-256-GCM encrypted + PyMuPDF extracted)
    uploads = [
        ("hdfc_primary_6m.pdf", "bank_statement", "HDFC Primary"),
        ("icici_secondary_6m.pdf", "bank_statement", "ICICI Secondary"),
        ("salary_slip_dec2026.pdf", "salary_slip", "Salary Slip"),
        ("freelance_invoices_6m.pdf", "invoice", "Freelance Invoices"),
    ]
    for fname, dtype, label in uploads:
        up = api_client.post(
            "/api/documents/upload",
            headers=ow_h,
            files={"file": (fname, pdf_by_name[fname], "application/pdf")},
            data={"doc_type": dtype, "request_id": request_id, "account_label": label, "auto_extract": "true"},
        )
        assert up.status_code == 201, up.text
        assert up.json()["document"]["extracted_row_count"] >= 1

    # 3. RBAC check: Administrator MUST be blocked (403) from reading raw financial documents
    assert api_client.get("/api/documents", headers=ad_h).status_code == 403
    # Verifier MUST also be blocked (403) from Owner's raw documents
    assert api_client.get("/api/documents", headers=vr_h).status_code == 403

    # 4. Owner runs reconciliation
    rec_resp = api_client.post(
        "/api/reconciliation/run",
        headers=ow_h,
        json={"request_id": request_id, "document_ids": [], "use_gemini": False},
    )
    assert rec_resp.status_code == 200, rec_resp.text
    rec = rec_resp.json()
    assert rec["monthly_average"] == 65000.0
    assert rec["threshold_passed"] is True
    assert len(rec["excluded_transfers"]) == 1
    assert len(rec["excluded_duplicates"]) == 1
    assert len(rec["invoice_matches"]) == 6

    # 5. Owner approves & digitally signs selective-disclosure report
    app_resp = api_client.post(
        "/api/reconciliation/approve",
        headers=ow_h,
        json={
            "reconciliation_id": rec["id"],
            "included_categories": ["salary", "freelance", "business"],
            "redact_descriptions": False,
            "expiry_hours": 48,
        },
    )
    assert app_resp.status_code == 201, app_resp.text
    report = app_resp.json()["report"]
    share_token = app_resp.json()["share_access_token"]
    report_id = report["id"]

    # 6. Verifier views report & downloads redacted PDF
    vr_reports = api_client.get("/api/reports/verifier", headers=vr_h)
    assert vr_reports.status_code == 200
    assert len(vr_reports.json()) == 1
    payload = vr_reports.json()[0]["report_payload"]
    assert payload["monthly_average"] == 65000.0
    assert payload["status_label"] == "PASSED"

    # Ensure personal spending / full account numbers never leaked into report payload
    payload_str = str(payload)
    assert "Swiggy" not in payload_str
    assert "Amazon" not in payload_str
    assert "450188991234" not in payload_str

    pdf_resp = api_client.get(f"/api/reports/{report_id}/pdf", headers=vr_h)
    assert pdf_resp.status_code == 200
    assert pdf_resp.content.startswith(b"%PDF")

    # 7. Share token works
    tok_resp = api_client.get(f"/api/reports/shared/{share_token}")
    assert tok_resp.status_code == 200

    # 8. Signature verifies authentic report
    ok_check = api_client.post(
        "/api/reports/verify-signature",
        json={
            "report_payload": payload,
            "signature_ed25519": report["signature_ed25519"],
            "signing_public_key": report["signing_public_key"],
            "claimed_payload_sha256": report["payload_sha256"],
        },
    )
    assert ok_check.json()["valid"] is True

    # 9. Single-digit tamper MUST immediately fail verification
    tampered = copy.deepcopy(payload)
    tampered["monthly_average"] = 65001.0
    bad_check = api_client.post(
        "/api/reports/verify-signature",
        json={
            "report_payload": tampered,
            "signature_ed25519": report["signature_ed25519"],
            "signing_public_key": report["signing_public_key"],
            "claimed_payload_sha256": report["payload_sha256"],
        },
    )
    assert bad_check.json()["valid"] is False
    assert "TAMPERED" in bad_check.json()["verdict"]

    # 10. Owner revokes report -> Verifier & share token immediately lose access
    rev_resp = api_client.post(f"/api/reports/{report_id}/revoke", headers=ow_h)
    assert rev_resp.status_code == 200
    assert api_client.get(f"/api/reports/{report_id}", headers=vr_h).status_code == 403
    assert api_client.get(f"/api/reports/shared/{share_token}").status_code == 403

    # 11. Admin monitors system metadata & verifies unbroken SHA-256 hash chain
    ov_resp = api_client.get("/api/admin/overview", headers=ad_h)
    assert ov_resp.status_code == 200
    ov = ov_resp.json()
    assert ov["total_users"] == 3
    assert ov["total_encrypted_documents"] == 4
    assert ov["revoked_reports"] == 1
    assert ov["audit_chain_integrity"]["valid"] is True
