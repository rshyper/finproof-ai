from __future__ import annotations

import copy
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from backend.security import hash_password
from scripts.generate_demo_data import generate_all_scenarios


def _register(client: TestClient, email: str, name: str, role: str) -> dict:
    resp = client.post(
        "/api/auth/register",
        json={"email": email, "full_name": name, "password": "Password123!", "role": role},
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _upload_pack(client: TestClient, headers: dict, request_id: str, files: list[tuple[Path, str, str]]) -> list[str]:
    doc_ids: list[str] = []
    for path, doc_type, label in files:
        up = client.post(
            "/api/documents/upload",
            headers=headers,
            files={"file": (path.name, path.read_bytes(), "application/pdf")},
            data={"doc_type": doc_type, "request_id": request_id, "account_label": label, "auto_extract": "true"},
        )
        assert up.status_code == 201, f"{path.name}: {up.text}"
        doc_ids.append(up.json()["document"]["id"])
    return doc_ids


def _make_request(client: TestClient, vr_h: dict, owner_email: str, purpose: str, min_income: float, months: int) -> str:
    resp = client.post(
        "/api/requests",
        headers=vr_h,
        json={
            "owner_email": owner_email,
            "purpose": purpose,
            "min_monthly_income": min_income,
            "period_months": months,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()["id"]


# -----------------------------------------------------------------------------
# 1. Auth & Strict Multi-Role / Cross-Tenant RBAC Matrix
# -----------------------------------------------------------------------------
def test_auth_validation_and_rbac_isolation(api_client: TestClient, fake_repo) -> None:
    # Weak password rejected
    weak = api_client.post(
        "/api/auth/register",
        json={"email": "w@example.com", "full_name": "Weak User", "password": "123", "role": "owner"},
    )
    assert weak.status_code == 422

    # Public self-registration as Admin MUST be blocked
    blocked_admin = api_client.post(
        "/api/auth/register",
        json={"email": "hacker@example.com", "full_name": "Fake Admin", "password": "Password123!", "role": "admin"},
    )
    assert blocked_admin.status_code in (403, 422)

    owner_a = _register(api_client, "ownera@example.com", "Owner A", "owner")
    owner_b = _register(api_client, "ownerb@example.com", "Owner B", "owner")
    ver_a = _register(api_client, "vera@example.com", "Verifier A", "verifier")
    ver_b = _register(api_client, "verb@example.com", "Verifier B", "verifier")

    # Non-admin accounts MUST be blocked from dedicated /admin-login portal
    assert api_client.post(
        "/api/auth/admin-login",
        json={"email": "ownera@example.com", "password": "Password123!"},
    ).status_code == 403

    # Pre-provisioned admin signs in via dedicated /admin-login portal
    fake_repo.create_user(
        {
            "email": "admin1@example.com",
            "full_name": "Admin One",
            "password_hash": hash_password("AdminPass123!"),
            "role": "admin",
            "organization": "FinProof Security",
            "is_active": True,
        }
    )
    admin_resp = api_client.post("/api/auth/admin-login", json={"email": "admin1@example.com", "password": "AdminPass123!"})
    assert admin_resp.status_code == 200
    admin = admin_resp.json()

    # Duplicate email rejected
    dup = api_client.post(
        "/api/auth/register",
        json={"email": "ownera@example.com", "full_name": "Dup", "password": "Password123!", "role": "owner"},
    )
    assert dup.status_code == 409

    # Wrong password rejected
    bad_login = api_client.post("/api/auth/login", json={"email": "ownera@example.com", "password": "WrongPassword!"})
    assert bad_login.status_code == 401

    # Missing / invalid JWT rejected
    assert api_client.get("/api/documents").status_code == 401
    assert api_client.get("/api/documents", headers={"Authorization": "Bearer not-a-real-jwt"}).status_code == 401

    ow_a = {"Authorization": f"Bearer {owner_a['access_token']}"}
    ow_b = {"Authorization": f"Bearer {owner_b['access_token']}"}
    v_a = {"Authorization": f"Bearer {ver_a['access_token']}"}
    v_b = {"Authorization": f"Bearer {ver_b['access_token']}"}
    ad = {"Authorization": f"Bearer {admin['access_token']}"}

    # Admin strictly blocked from financial endpoints
    assert api_client.get("/api/documents", headers=ad).status_code == 403
    assert api_client.get("/api/reconciliation/mine", headers=ad).status_code == 403
    assert api_client.get("/api/reports/owner", headers=ad).status_code == 403
    assert api_client.get("/api/reports/verifier", headers=ad).status_code == 403

    # Owner & Verifier blocked from Admin endpoints
    assert api_client.get("/api/admin/overview", headers=ow_a).status_code == 403
    assert api_client.get("/api/admin/audit-logs", headers=v_a).status_code == 403

    # Owner cannot create verification requests
    assert api_client.post(
        "/api/requests",
        headers=ow_a,
        json={"owner_email": "ownerb@example.com", "purpose": "Test", "min_monthly_income": 50000, "period_months": 6},
    ).status_code == 403

    # Cross-owner document isolation
    packs = generate_all_scenarios(base_dir=Path("demo_data"))
    req_a = _make_request(api_client, v_a, "ownera@example.com", "Loan check", 50000, 6)
    doc_ids = _upload_pack(api_client, ow_a, req_a, [(packs["scenario_1_freelancer_pass"][0], "bank_statement", "A")])
    assert api_client.get(f"/api/documents/{doc_ids[0]}/transactions", headers=ow_b).status_code == 404
    assert api_client.delete(f"/api/documents/{doc_ids[0]}", headers=ow_b).status_code == 404

    # Cross-verifier report isolation
    rec = api_client.post("/api/reconciliation/run", headers=ow_a, json={"request_id": req_a, "document_ids": doc_ids, "use_gemini": False})
    assert rec.status_code == 200
    app_r = api_client.post("/api/reconciliation/approve", headers=ow_a, json={"reconciliation_id": rec.json()["id"], "included_categories": ["salary"], "expiry_hours": 24})
    assert app_r.status_code == 201
    rep_id = app_r.json()["report"]["id"]
    assert api_client.get(f"/api/reports/{rep_id}", headers=v_b).status_code == 403
    assert api_client.get(f"/api/reports/{rep_id}/pdf", headers=v_b).status_code == 403

    # Owner B can reject a request targeting Owner B
    req_b = _make_request(api_client, v_b, "ownerb@example.com", "Rental", 40000, 3)
    rej = api_client.post(f"/api/requests/{req_b}/reject", headers=ow_b, json={"reason": "Not applying anymore"})
    assert rej.status_code == 200
    assert rej.json()["status"] == "rejected"


# -----------------------------------------------------------------------------
# 2. Upload Validation & Corrupt PDF Protection
# -----------------------------------------------------------------------------
def test_upload_validation_and_corrupt_pdf(api_client: TestClient) -> None:
    owner = _register(api_client, "val@example.com", "Val Owner", "owner")
    ow = {"Authorization": f"Bearer {owner['access_token']}"}

    # Unsupported extension
    bad_ext = api_client.post(
        "/api/documents/upload",
        headers=ow,
        files={"file": ("virus.exe", b"MZ...", "application/octet-stream")},
        data={"doc_type": "bank_statement"},
    )
    assert bad_ext.status_code == 400

    # Empty file
    empty = api_client.post(
        "/api/documents/upload",
        headers=ow,
        files={"file": ("empty.pdf", b"", "application/pdf")},
        data={"doc_type": "bank_statement"},
    )
    assert empty.status_code == 400

    # Invalid doc_type
    bad_type = api_client.post(
        "/api/documents/upload",
        headers=ow,
        files={"file": ("ok.pdf", b"%PDF-1.4", "application/pdf")},
        data={"doc_type": "passport"},
    )
    assert bad_type.status_code == 400

    # Corrupt PDF bytes -> clean 400 (NOT unhandled 500)
    corrupt = api_client.post(
        "/api/documents/upload",
        headers=ow,
        files={"file": ("corrupt.pdf", b"not actually a pdf at all!", "application/pdf")},
        data={"doc_type": "bank_statement", "auto_extract": "true"},
    )
    assert corrupt.status_code == 400
    assert "not a valid readable PDF" in corrupt.json()["detail"]

    # Truncated PDF passing magic bytes -> still caught cleanly as 400
    corrupt2 = api_client.post(
        "/api/documents/upload",
        headers=ow,
        files={"file": ("corrupt2.pdf", b"%PDF-1.4 garbage bytes", "application/pdf")},
        data={"doc_type": "bank_statement", "auto_extract": "true"},
    )
    assert corrupt2.status_code == 400

    # Reconcile with 0 documents -> clean 400
    verifier = _register(api_client, "valver@example.com", "Val Ver", "verifier")
    v_h = {"Authorization": f"Bearer {verifier['access_token']}"}
    req_id = _make_request(api_client, v_h, "val@example.com", "Test", 50000, 6)
    no_docs = api_client.post("/api/reconciliation/run", headers=ow, json={"request_id": req_id, "document_ids": [], "use_gemini": False})
    assert no_docs.status_code == 400


# -----------------------------------------------------------------------------
# 3. All 6 Multi-Scenario Sample Packs End-to-End Verification
# -----------------------------------------------------------------------------
def test_all_six_scenario_packs(api_client: TestClient, tmp_path: Path) -> None:
    packs = generate_all_scenarios(base_dir=tmp_path)
    verifier = _register(api_client, "allver@example.com", "All Verifier", "verifier")
    v_h = {"Authorization": f"Bearer {verifier['access_token']}"}

    # --- Scenario 2: Real-world multi-line HDFC 3m (PASS on 3m, FAIL on 6m) ---
    o2 = _register(api_client, "s2@example.com", "Aarav S2", "owner")
    o2_h = {"Authorization": f"Bearer {o2['access_token']}"}
    r2_3m = _make_request(api_client, v_h, "s2@example.com", "3m Rental", 50000, 3)
    p2 = packs["scenario_2_salaried_hdfc_3m"]
    d2 = _upload_pack(api_client, o2_h, r2_3m, [(p2[0], "bank_statement", "HDFC"), (p2[1], "salary_slip", "Slip")])
    rec2_3m = api_client.post("/api/reconciliation/run", headers=o2_h, json={"request_id": r2_3m, "document_ids": d2, "use_gemini": False}).json()
    assert rec2_3m["monthly_average"] == 55366.67
    assert rec2_3m["threshold_passed"] is True
    assert rec2_3m["total_verified_income"] == 166100.0

    r2_6m = _make_request(api_client, v_h, "s2@example.com", "6m Loan", 50000, 6)
    rec2_6m = api_client.post("/api/reconciliation/run", headers=o2_h, json={"request_id": r2_6m, "document_ids": d2, "use_gemini": False}).json()
    assert rec2_6m["monthly_average"] == 27683.33
    assert rec2_6m["threshold_passed"] is False

    # --- Scenario 3: Below Threshold (Rs. 42,000/mo NOT MET vs Rs. 50,000) ---
    o3 = _register(api_client, "s3@example.com", "Rohan S3", "owner")
    o3_h = {"Authorization": f"Bearer {o3['access_token']}"}
    r3 = _make_request(api_client, v_h, "s3@example.com", "Apartment", 50000, 3)
    p3 = packs["scenario_3_below_threshold_fail"]
    d3 = _upload_pack(api_client, o3_h, r3, [(p3[0], "bank_statement", "Axis"), (p3[1], "salary_slip", "Slip")])
    rec3 = api_client.post("/api/reconciliation/run", headers=o3_h, json={"request_id": r3, "document_ids": d3, "use_gemini": False}).json()
    assert rec3["monthly_average"] == 42000.0
    assert rec3["threshold_passed"] is False

    # --- Scenario 4: Self-Transfer Trap + Unpaid Invoice ---
    o4 = _register(api_client, "s4@example.com", "Neha S4", "owner")
    o4_h = {"Authorization": f"Bearer {o4['access_token']}"}
    r4 = _make_request(api_client, v_h, "s4@example.com", "Car Loan", 50000, 3)
    p4 = packs["scenario_4_self_transfer_trap"]
    d4 = _upload_pack(api_client, o4_h, r4, [
        (p4[0], "bank_statement", "SBI"),
        (p4[1], "bank_statement", "Kotak"),
        (p4[2], "invoice", "Unpaid Invoice"),
    ])
    rec4 = api_client.post("/api/reconciliation/run", headers=o4_h, json={"request_id": r4, "document_ids": d4, "use_gemini": False}).json()
    assert rec4["monthly_average"] == 30000.0
    assert rec4["threshold_passed"] is False
    assert len(rec4["excluded_transfers"]) == 3
    assert len(rec4["invoice_matches"]) == 0

    # --- Scenario 5: Irregular Income + IsolationForest Anomaly ---
    o5 = _register(api_client, "s5@example.com", "Kabir S5", "owner")
    o5_h = {"Authorization": f"Bearer {o5['access_token']}"}
    r5 = _make_request(api_client, v_h, "s5@example.com", "Credit Card", 50000, 6)
    p5 = packs["scenario_5_irregular_anomaly"]
    d5 = _upload_pack(api_client, o5_h, r5, [(p5[0], "bank_statement", "ICICI")])
    rec5 = api_client.post("/api/reconciliation/run", headers=o5_h, json={"request_id": r5, "document_ids": d5, "use_gemini": False}).json()
    assert rec5["consistency_score"] < 40.0
    assert len(rec5["anomalies"]) >= 1
    assert any(a["amount"] == 180000.0 for a in rec5["anomalies"])

    # --- Scenario 6: Overlapping Quarterly Statements (October deduped!) ---
    o6 = _register(api_client, "s6@example.com", "Priya S6", "owner")
    o6_h = {"Authorization": f"Bearer {o6['access_token']}"}
    r6 = _make_request(api_client, v_h, "s6@example.com", "Lease", 50000, 6)
    p6 = packs["scenario_6_duplicates_overlap"]
    d6 = _upload_pack(api_client, o6_h, r6, [(p6[0], "bank_statement", "Part 1"), (p6[1], "bank_statement", "Part 2")])
    rec6 = api_client.post("/api/reconciliation/run", headers=o6_h, json={"request_id": r6, "document_ids": d6, "use_gemini": False}).json()
    assert rec6["monthly_average"] == 50000.0
    assert rec6["total_verified_income"] == 300000.0
    assert rec6["threshold_passed"] is True
    assert len(rec6["excluded_duplicates"]) == 2  # Salary + Swiggy from overlapping Oct


# -----------------------------------------------------------------------------
# 4. Selective Disclosure, Description Redaction, Expiry & Malformed Signatures
# -----------------------------------------------------------------------------
def test_selective_disclosure_expiry_and_malformed_signature(api_client: TestClient, fake_repo, tmp_path: Path) -> None:
    packs = generate_all_scenarios(base_dir=tmp_path)
    owner = _register(api_client, "sd@example.com", "SD Owner", "owner")
    verifier = _register(api_client, "sdv@example.com", "SD Verifier", "verifier")
    ow = {"Authorization": f"Bearer {owner['access_token']}"}
    vh = {"Authorization": f"Bearer {verifier['access_token']}"}

    req_id = _make_request(api_client, vh, "sd@example.com", "Selective Test", 50000, 6)
    p1 = packs["scenario_1_freelancer_pass"]
    doc_ids = _upload_pack(api_client, ow, req_id, [(p1[0], "bank_statement", "HDFC"), (p1[1], "bank_statement", "ICICI")])
    rec = api_client.post("/api/reconciliation/run", headers=ow, json={"request_id": req_id, "document_ids": doc_ids, "use_gemini": False}).json()

    # Share ONLY salary + freelance (omit business) AND redact descriptions
    approved = api_client.post(
        "/api/reconciliation/approve",
        headers=ow,
        json={
            "reconciliation_id": rec["id"],
            "included_categories": ["salary", "freelance"],
            "redact_descriptions": True,
            "expiry_hours": 1,
        },
    ).json()
    report = approved["report"]
    token = approved["share_access_token"]
    payload = report["report_payload"]

    assert payload["monthly_average"] == 55000.0  # 30k salary + 25k freelance (10k business omitted!)
    assert payload["threshold_passed"] is True
    assert "business" not in payload["source_breakdown"]
    assert all(tx["description"] == "[Redacted]" for tx in payload["supporting_transactions"])

    # Malformed signature returns valid=False (never crashes with 500)
    bad_sig = api_client.post(
        "/api/reports/verify-signature",
        json={"report_payload": payload, "signature_ed25519": "!!!not-base64!!!", "signing_public_key": report["signing_public_key"]},
    )
    assert bad_sig.status_code == 200
    assert bad_sig.json()["valid"] is False

    # Mutating a nested transaction description MUST fail verification
    tampered = copy.deepcopy(payload)
    tampered["supporting_transactions"][0]["amount"] = 99999.0
    t_res = api_client.post(
        "/api/reports/verify-signature",
        json={
            "report_payload": tampered,
            "signature_ed25519": report["signature_ed25519"],
            "signing_public_key": report["signing_public_key"],
            "claimed_payload_sha256": report["payload_sha256"],
        },
    ).json()
    assert t_res["valid"] is False

    # Expired report MUST block access for both Verifier and share token
    past = (datetime.now(timezone.utc) - timedelta(hours=2)).isoformat()
    fake_repo.update_report(report["id"], {"expires_at": past})
    assert api_client.get(f"/api/reports/{report['id']}", headers=vh).status_code == 403
    assert api_client.get(f"/api/reports/shared/{token}").status_code == 403
    assert api_client.get(f"/api/reports/{report['id']}/pdf", headers=vh).status_code == 403
    assert api_client.get("/api/reports/verifier", headers=vh).json()[0]["access_status"] == "expired"
