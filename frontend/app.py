"""FinProof AI — Pure-Python Streamlit Dashboard (No HTML, CSS, or JavaScript)."""

from __future__ import annotations

import copy
import json
import os
from typing import Any

import pandas as pd
import streamlit as st

from api_client import FinProofAPIError, FinProofClient

st.set_page_config(
    page_title="FinProof AI",
    page_icon=":material/verified_user:",
    layout="wide",
    initial_sidebar_state="expanded",
)


def _get_default_api_url() -> str:
    try:
        if "API_BASE_URL" in st.secrets:
            return str(st.secrets["API_BASE_URL"])
    except Exception:
        pass
    return os.environ.get("API_BASE_URL", "http://127.0.0.1:8000")


def _init_session() -> None:
    st.session_state.setdefault("api_url", _get_default_api_url())
    st.session_state.setdefault("token", None)
    st.session_state.setdefault("user", None)
    st.session_state.setdefault("last_reconciliation", None)
    st.session_state.setdefault("last_share_token", None)


def _client() -> FinProofClient:
    return FinProofClient(st.session_state["api_url"], st.session_state["token"])


def _fmt_inr(value: float | int) -> str:
    return f"₹{float(value):,.2f}"


def _render_sidebar() -> None:
    with st.sidebar:
        st.title("FinProof AI")
        st.caption("Privacy-Preserving Financial Verification")
        st.divider()

        api_url = st.text_input("Backend API URL", value=st.session_state["api_url"])
        st.session_state["api_url"] = api_url.strip().rstrip("/")

        if st.button("Check Backend Status", width="stretch"):
            try:
                status_info = _client().health()
                if status_info.get("status") == "ok":
                    st.success("Backend healthy & configured")
                else:
                    missing = ", ".join(status_info.get("missing_env_vars", []))
                    st.warning(f"Backend running; missing env vars: {missing}")
                st.caption(
                    f"OCR: {'Enabled' if status_info.get('paddle_ocr_enabled') else 'Disabled'} | "
                    f"Gemini: {'Ready' if status_info.get('gemini_configured') else 'Fallback Mode'}"
                )
            except FinProofAPIError as exc:
                st.error(exc.message)

        if st.session_state.get("user"):
            u = st.session_state["user"]
            st.divider()
            st.markdown(f"**{u['full_name']}**")
            st.caption(f"{u['email']}")
            st.badge(u["role"].upper(), color="blue")
            if st.button("Sign Out", width="stretch"):
                st.session_state["token"] = None
                st.session_state["user"] = None
                st.session_state["last_reconciliation"] = None
                st.session_state["last_share_token"] = None
                st.rerun()


def _render_signature_verifier_tool(
    prefill_payload: dict[str, Any] | None = None,
    prefill_signature: str = "",
    prefill_public_key: str = "",
    prefill_sha256: str = "",
    key_prefix: str = "pub",
) -> None:
    st.subheader("Ed25519 Digital Signature & Tamper Check")
    st.caption(
        "Paste a signed report JSON payload and Ed25519 signature. "
        "Try changing a single digit in `monthly_average` to confirm tamper detection."
    )

    payload_text = st.text_area(
        "Report Payload (JSON)",
        value=json.dumps(prefill_payload or {}, indent=2),
        height=220,
        key=f"{key_prefix}_payload",
    )
    sig_text = st.text_input(
        "Ed25519 Signature (Base64)",
        value=prefill_signature,
        key=f"{key_prefix}_sig",
    )
    pub_text = st.text_input(
        "Signing Public Key (Base64, optional — defaults to server key)",
        value=prefill_public_key,
        key=f"{key_prefix}_pub",
    )
    hash_text = st.text_input(
        "Claimed SHA-256 Hash (optional)",
        value=prefill_sha256,
        key=f"{key_prefix}_sha",
    )

    if st.button("Verify Signature", type="primary", key=f"{key_prefix}_btn"):
        try:
            parsed_payload = json.loads(payload_text)
        except json.JSONDecodeError as exc:
            st.error(f"Invalid JSON payload: {exc}")
            return

        try:
            res = _client().verify_signature(
                report_payload=parsed_payload,
                signature_ed25519=sig_text,
                signing_public_key=pub_text or None,
                claimed_payload_sha256=hash_text or None,
            )
            if res["valid"]:
                st.success(f"VALID & AUTHENTIC — {res['message']}")
            else:
                st.error(f"{res['verdict']} — {res['message']}")
            with st.expander("Cryptographic Details"):
                st.json(res)
        except FinProofAPIError as exc:
            st.error(exc.message)


def _render_auth_screen() -> None:
    st.title("FinProof AI")
    st.subheader("Privacy-Preserving Financial Verification with Explainable Income Reconciliation")

    col_a, col_b, col_c = st.columns(3)
    with col_a:
        with st.container(border=True):
            st.markdown("**Document Owners**")
            st.caption("Upload encrypted statements, reconcile multi-source income, redact private spending, and approve signed reports.")
    with col_b:
        with st.container(border=True):
            st.markdown("**Verifiers**")
            st.caption("Request only the income proof you need and cryptographically verify signed, redacted reports.")
    with col_c:
        with st.container(border=True):
            st.markdown("**Administrators**")
            st.caption("Monitor system health and SHA-256 hash-chained audit logs without accessing raw financial documents.")

    tab_login, tab_register, tab_admin, tab_verify = st.tabs(
        ["Sign In", "Create Account", "Admin Login", "Public Signature Verifier"]
    )

    with tab_login:
        with st.form("login_form"):
            email = st.text_input("Email Address")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Sign In", type="primary", width="stretch")
        if submitted:
            try:
                data = _client().login(email=email, password=password)
                st.session_state["token"] = data["access_token"]
                st.session_state["user"] = data["user"]
                st.rerun()
            except FinProofAPIError as exc:
                st.error(exc.message)

    with tab_register:
        with st.form("register_form"):
            full_name = st.text_input("Full Name")
            email = st.text_input("Email Address")
            password = st.text_input("Password (min 8 chars)", type="password")
            role = st.selectbox(
                "Account Role",
                options=["owner", "verifier"],
                format_func=lambda r: {
                    "owner": "Document owner",
                    "verifier": "Verifier",
                }[r],
            )
            org = st.text_input("Organization (Optional)")
            submitted = st.form_submit_button("Register", type="primary", width="stretch")
        if submitted:
            try:
                data = _client().register(
                    email=email,
                    full_name=full_name,
                    password=password,
                    role=role,
                    organization=org,
                )
                st.session_state["token"] = data["access_token"]
                st.session_state["user"] = data["user"]
                st.success("Account created successfully.")
                st.rerun()
            except FinProofAPIError as exc:
                st.error(exc.message)

    with tab_admin:
        st.caption(
            "Admin accounts cannot be created publicly. "
            "Provision an Admin account via `python scripts/create_admin.py` and sign in below."
        )
        with st.form("admin_login_form"):
            admin_email = st.text_input("Admin Email Address")
            admin_password = st.text_input("Admin Password", type="password")
            admin_submitted = st.form_submit_button("Sign In as Admin", type="primary", width="stretch")
        if admin_submitted:
            try:
                data = _client().admin_login(email=admin_email, password=admin_password)
                st.session_state["token"] = data["access_token"]
                st.session_state["user"] = data["user"]
                st.rerun()
            except FinProofAPIError as exc:
                st.error(exc.message)

    with tab_verify:
        _render_signature_verifier_tool(key_prefix="auth_pub")


def _render_owner_dashboard() -> None:
    st.title("Document Owner Dashboard")
    st.caption("Your financial files are encrypted with AES-256-GCM. You control exactly what is shared and signed.")

    client = _client()
    tab_req, tab_docs, tab_rec, tab_rep = st.tabs(
        ["Verification Requests", "Encrypted Documents", "Reconcile & Approve", "Shared Reports"]
    )

    # --- Tab 1: Requests ---
    with tab_req:
        st.subheader("Incoming Verification Requests")
        try:
            requests_list = client.owner_requests()
        except FinProofAPIError as exc:
            st.error(exc.message)
            requests_list = []

        if not requests_list:
            st.info("No verification requests yet. Ask a Verifier to create a request targeting your email address.")
        else:
            for req in requests_list:
                with st.container(border=True):
                    c1, c2, c3, c4 = st.columns([3, 2, 1.5, 1.5])
                    c1.markdown(f"**{req['purpose']}**")
                    c1.caption(f"Request ID: `{req['id'][:8]}...` | {req.get('notes', '')}")
                    c2.metric("Required Avg / Mo", _fmt_inr(req["min_monthly_income"]))
                    c3.metric("Period", f"{req['period_months']} mo")
                    c4.metric("Status", req["status"].upper())

                    if req["status"] in ("pending", "in_review"):
                        with st.expander("Reject this request"):
                            reason = st.text_input("Rejection reason", value="Declined by owner", key=f"rej_{req['id']}")
                            if st.button("Confirm Reject", key=f"btn_rej_{req['id']}"):
                                try:
                                    client.reject_request(req["id"], reason)
                                    st.success("Request rejected.")
                                    st.rerun()
                                except FinProofAPIError as exc:
                                    st.error(exc.message)

    # --- Tab 2: Encrypted Documents ---
    with tab_docs:
        st.subheader("Upload Financial Documents (AES-256-GCM Encrypted)")
        with st.container(border=True):
            with st.form("upload_doc_form", clear_on_submit=True):
                c1, c2 = st.columns(2)
                uploaded = c1.file_uploader(
                    "Choose PDF or Scanned Image",
                    type=["pdf", "png", "jpg", "jpeg"],
                )
                doc_type = c2.selectbox(
                    "Document Type",
                    options=["bank_statement", "salary_slip", "invoice"],
                    format_func=lambda x: {
                        "bank_statement": "Bank Statement",
                        "salary_slip": "Salary Slip",
                        "invoice": "Freelance Invoice",
                    }[x],
                )
                c3, c4 = st.columns(2)
                account_label = c3.text_input("Account / Source Label", placeholder="e.g., HDFC Primary Savings")
                account_hint = c4.text_input("Account Number (auto-masked as XXXX-1234)", placeholder="Optional")
                auto_extract = st.checkbox("Run hybrid extraction (PyMuPDF / PaddleOCR) immediately", value=True)
                do_upload = st.form_submit_button("Encrypt & Upload", type="primary")

            if do_upload:
                if not uploaded:
                    st.warning("Please select a file to upload.")
                else:
                    try:
                        with st.spinner("Encrypting with AES-256-GCM and extracting transactions..."):
                            resp = client.upload_document(
                                file_name=uploaded.name,
                                file_bytes=uploaded.getvalue(),
                                content_type=uploaded.type or "application/pdf",
                                doc_type=doc_type,
                                account_label=account_label,
                                account_number_hint=account_hint,
                                auto_extract=auto_extract,
                            )
                        doc_info = resp["document"]
                        st.success(
                            f"Uploaded `{doc_info['filename']}` — extracted {doc_info['extracted_row_count']} row(s) "
                            f"via `{doc_info['extraction_method']}`."
                        )
                        for w in resp.get("warnings", []):
                            st.warning(w)
                    except FinProofAPIError as exc:
                        st.error(exc.message)

        st.divider()
        st.subheader("Your Encrypted Document Vault")
        try:
            docs = client.list_documents()
        except FinProofAPIError as exc:
            st.error(exc.message)
            docs = []

        if not docs:
            st.info("No documents uploaded yet.")
        else:
            df_docs = pd.DataFrame(docs)[
                ["filename", "doc_type", "account_label", "account_number_masked", "extraction_method", "extracted_row_count", "uploaded_at"]
            ]
            st.dataframe(df_docs, width="stretch", hide_index=True)

            for d in docs:
                with st.expander(f"{d['filename']} ({d['doc_type']}) — {d['extracted_row_count']} rows"):
                    c1, c2, c3, c4 = st.columns(4)
                    if c1.button("Inspect Extracted Rows", key=f"tx_{d['id']}"):
                        try:
                            txs = client.document_transactions(d["id"])
                            if txs:
                                cols = ["tx_date", "direction", "category", "amount", "description", "account_number_masked", "reference_id"]
                                st.dataframe(pd.DataFrame(txs)[cols], width="stretch", hide_index=True)
                            else:
                                st.info("No rows extracted.")
                        except FinProofAPIError as exc:
                            st.error(exc.message)
                    if c2.button("Re-extract Rows", key=f"reex_{d['id']}"):
                        try:
                            res_ex = client.reextract_document(d["id"])
                            st.success(f"Re-extracted {res_ex['document']['extracted_row_count']} row(s) via {res_ex['document']['extraction_method']}.")
                            for w in res_ex.get("warnings", []):
                                st.warning(w)
                        except FinProofAPIError as exc:
                            st.error(exc.message)
                    if d["filename"].lower().endswith(".pdf"):
                        if c3.button("Generate Redacted Copy", key=f"red_{d['id']}"):
                            try:
                                pdf_bytes = client.download_redacted_source_pdf(d["id"])
                                st.download_button(
                                    "Download Permanently Redacted PDF",
                                    data=pdf_bytes,
                                    file_name=f"redacted_{d['filename']}",
                                    mime="application/pdf",
                                    key=f"dl_red_{d['id']}",
                                )
                            except FinProofAPIError as exc:
                                st.error(exc.message)
                    if c4.button("Delete Document", key=f"del_{d['id']}"):
                        try:
                            client.delete_document(d["id"])
                            st.success("Deleted from encrypted storage.")
                            st.rerun()
                        except FinProofAPIError as exc:
                            st.error(exc.message)

    # --- Tab 3: Reconcile & Selective Disclosure ---
    with tab_rec:
        st.subheader("Multi-Source Reconciliation & Selective Disclosure")
        if not requests_list or not docs:
            st.info("You need at least one verification request and one uploaded document to run reconciliation.")
        else:
            req_map = {
                f"{r['purpose']} — min {_fmt_inr(r['min_monthly_income'])}/mo ({r['period_months']} mo) [{r['status']}]": r
                for r in requests_list
                if r["status"] in ("pending", "in_review", "approved")
            }
            if not req_map:
                st.info("No active requests available for reconciliation.")
            else:
                selected_req_label = st.selectbox("Select Verification Request", list(req_map.keys()))
                selected_req = req_map[selected_req_label]
                doc_map = {f"{d['filename']} ({d['doc_type']}, {d['account_number_masked']})": d["id"] for d in docs}
                selected_doc_labels = st.multiselect(
                    "Select Documents to Reconcile",
                    options=list(doc_map.keys()),
                    default=list(doc_map.keys()),
                )
                use_gemini = st.checkbox("Use Gemini API for plain-English summary", value=True)

                if st.button("Run Reconciliation & AI Analysis", type="primary"):
                    try:
                        with st.spinner("Deduplicating, excluding internal self-transfers, matching invoices, and running ML/AI analysis..."):
                            rec = client.run_reconciliation(
                                request_id=selected_req["id"],
                                document_ids=[doc_map[lbl] for lbl in selected_doc_labels],
                                use_gemini=use_gemini,
                            )
                        st.session_state["last_reconciliation"] = rec
                        st.success("Reconciliation completed!")
                    except FinProofAPIError as exc:
                        st.error(exc.message)

        rec = st.session_state.get("last_reconciliation")
        if rec:
            st.divider()
            k1, k2, k3, k4 = st.columns(4)
            k1.metric("Monthly Average", _fmt_inr(rec["monthly_average"]))
            k2.metric("Threshold Status", "PASSED" if rec["threshold_passed"] else "NOT MET")
            k3.metric("Consistency Score", f"{float(rec['consistency_score']):.1f} / 100")
            k4.metric("Self-Transfers Excluded", str(len(rec.get("excluded_transfers", []))))

            with st.container(border=True):
                st.markdown(f"**Explainable Summary** (`{rec.get('ai_provider', 'summary')}`)")
                st.write(rec.get("ai_summary", ""))

            bd = rec.get("source_breakdown", {})
            c_chart, c_bd = st.columns([2, 1])
            with c_chart:
                series = rec.get("monthly_series", [])
                if series:
                    st.markdown("**Monthly Income Trend**")
                    sdf = pd.DataFrame(series).set_index("month")[["salary", "freelance", "business"]]
                    st.bar_chart(sdf)
            with c_bd:
                st.markdown("**Monthly Source Breakdown**")
                for cat, amt in bd.items():
                    st.metric(cat.capitalize(), f"{_fmt_inr(amt)}/mo")

            with st.expander(f"Excluded Internal Self-Transfers ({len(rec.get('excluded_transfers', []))})"):
                if rec.get("excluded_transfers"):
                    st.dataframe(pd.DataFrame(rec["excluded_transfers"]), width="stretch", hide_index=True)
                else:
                    st.caption("None detected.")

            with st.expander(f"Removed Overlapping Duplicates ({len(rec.get('excluded_duplicates', []))})"):
                if rec.get("excluded_duplicates"):
                    st.dataframe(pd.DataFrame(rec["excluded_duplicates"]), width="stretch", hide_index=True)
                else:
                    st.caption("None detected.")

            with st.expander(f"Corroborated Freelance Invoices ({len(rec.get('invoice_matches', []))})"):
                if rec.get("invoice_matches"):
                    st.dataframe(pd.DataFrame(rec["invoice_matches"]), width="stretch", hide_index=True)
                else:
                    st.caption("None matched.")

            with st.expander(f"Personal / Redacted Rows NEVER Shared ({len(rec.get('redacted_transactions', []))})"):
                if rec.get("redacted_transactions"):
                    st.dataframe(pd.DataFrame(rec["redacted_transactions"]), width="stretch", hide_index=True)
                else:
                    st.caption("None.")

            if rec.get("anomalies"):
                with st.expander(f"Flagged Income Anomalies — Scikit-learn ({len(rec['anomalies'])})"):
                    st.dataframe(pd.DataFrame(rec["anomalies"]), width="stretch", hide_index=True)

            st.divider()
            st.subheader("Selective Disclosure Preview & Digital Signing")
            st.caption("Choose exactly what to share with the Verifier. Unchecked items are permanently omitted from the signed report and PDF.")

            # Keep category filter outside the form so transaction options update immediately
            inc_cats = st.multiselect(
                "Income Categories to Disclose",
                options=["salary", "freelance", "business"],
                default=["salary", "freelance", "business"],
                key=f"inc_cats_{rec['id']}",
            )
            inc_txs = rec.get("included_transactions", [])
            tx_options = {
                f"{t['tx_date']} | {t['category'].capitalize()} | {_fmt_inr(t['amount'])} | {t['description'][:36]}": t["id"]
                for t in inc_txs
                if t["category"] in inc_cats
            }

            with st.form("approve_report_form"):
                redact_desc = st.checkbox("Mask individual transaction descriptions in shared report", value=False)
                expiry_hours = st.slider("Access Link Expiry (hours)", min_value=1, max_value=720, value=168)
                selected_tx_labels = st.multiselect(
                    "Supporting Income Transactions to Include",
                    options=list(tx_options.keys()),
                    default=list(tx_options.keys()),
                )

                approve_btn = st.form_submit_button("Approve & Digitally Sign Report (Ed25519)", type="primary")

            if approve_btn:
                try:
                    with st.spinner("Building redacted PDF, computing SHA-256 hash, and signing with Ed25519..."):
                        approved = client.approve_report(
                            reconciliation_id=rec["id"],
                            included_categories=inc_cats,
                            included_transaction_ids=[tx_options[lbl] for lbl in selected_tx_labels],
                            redact_descriptions=redact_desc,
                            expiry_hours=expiry_hours,
                        )
                    st.session_state["last_share_token"] = approved["share_access_token"]
                    st.success("Report approved, permanently redacted, and digitally signed!")
                    st.info(
                        "One-time share token (copy now — only its SHA-256 hash is stored): "
                        f"`{approved['share_access_token']}`"
                    )
                except FinProofAPIError as exc:
                    st.error(exc.message)

    # --- Tab 4: Shared Reports ---
    with tab_rep:
        st.subheader("Approved & Signed Reports")
        if st.session_state.get("last_share_token"):
            st.info(f"Most recent share token: `{st.session_state['last_share_token']}`")

        try:
            reports = client.owner_reports()
        except FinProofAPIError as exc:
            st.error(exc.message)
            reports = []

        if not reports:
            st.info("No signed reports yet.")
        else:
            for rep in reports:
                payload = rep.get("report_payload", {})
                status_text = "REVOKED" if rep.get("is_revoked") else "ACTIVE"
                with st.container(border=True):
                    c1, c2, c3, c4 = st.columns([3, 2, 1.5, 1.5])
                    c1.markdown(f"**{payload.get('purpose', 'Verification Report')}**")
                    c1.caption(f"Report `{rep['id'][:8]}...` | Expires: {str(rep.get('expires_at', ''))[:19]} UTC")
                    c2.metric("Verified Avg / Mo", _fmt_inr(payload.get("monthly_average", 0)))
                    c3.metric("Result", payload.get("status_label", "—"))
                    c4.metric("Link Status", status_text)

                    b1, b2 = st.columns(2)
                    if b1.button("Download Signed PDF", key=f"ow_pdf_{rep['id']}"):
                        try:
                            pdf_bytes = client.download_report_pdf(rep["id"])
                            st.download_button(
                                "Save Redacted Report PDF",
                                data=pdf_bytes,
                                file_name=f"finproof_report_{rep['id'][:8]}.pdf",
                                mime="application/pdf",
                                key=f"ow_dl_{rep['id']}",
                            )
                        except FinProofAPIError as exc:
                            st.error(exc.message)
                    if not rep.get("is_revoked") and b2.button("Revoke Access Now", key=f"ow_rev_{rep['id']}"):
                        try:
                            client.revoke_report(rep["id"])
                            st.success("Access revoked immediately.")
                            st.rerun()
                        except FinProofAPIError as exc:
                            st.error(exc.message)


def _render_verifier_dashboard() -> None:
    st.title("Verifier Dashboard")
    st.caption("Request only the income proof you need and verify signed, owner-approved redacted reports.")

    client = _client()
    tab_new, tab_reqs, tab_reports, tab_tok = st.tabs(
        ["New Verification Request", "My Requests", "Approved Reports & Tamper Test", "Open Share Token"]
    )

    with tab_new:
        st.subheader("Create Income Verification Request")
        with st.form("create_req_form"):
            owner_email = st.text_input("Document Owner Email")
            purpose = st.text_input("Purpose", value="Rental income verification")
            c1, c2 = st.columns(2)
            min_income = c1.number_input("Minimum Monthly Income (INR)", min_value=1000.0, value=50000.0, step=1000.0)
            period_months = c2.number_input("Lookback Period (Months)", min_value=1, max_value=36, value=6)
            notes = st.text_area("Notes for Owner (Optional)", placeholder="e.g., 2BHK apartment lease application")
            submitted = st.form_submit_button("Send Verification Request", type="primary")
        if submitted:
            try:
                req = client.create_request(
                    owner_email=owner_email,
                    purpose=purpose,
                    min_monthly_income=min_income,
                    period_months=int(period_months),
                    notes=notes,
                )
                st.success(f"Request sent to `{req['owner_email']}` (ID: `{req['id'][:8]}...`).")
            except FinProofAPIError as exc:
                st.error(exc.message)

    with tab_reqs:
        st.subheader("Submitted Requests")
        try:
            reqs = client.verifier_requests()
        except FinProofAPIError as exc:
            st.error(exc.message)
            reqs = []
        if not reqs:
            st.info("No requests created yet.")
        else:
            st.dataframe(
                pd.DataFrame(reqs)[["purpose", "owner_email", "min_monthly_income", "period_months", "status", "created_at"]],
                width="stretch",
                hide_index=True,
            )

    with tab_reports:
        st.subheader("Owner-Approved Redacted Reports")
        try:
            reports = client.verifier_reports()
        except FinProofAPIError as exc:
            st.error(exc.message)
            reports = []

        if not reports:
            st.info("No approved reports shared with you yet.")
        else:
            for rep in reports:
                access_status = rep.get("access_status", "active")
                with st.container(border=True):
                    if access_status != "active":
                        st.warning(f"Report `{rep['id'][:8]}...` is **{access_status.upper()}**: {rep.get('access_message', '')}")
                        continue

                    payload = rep.get("report_payload", {})
                    c1, c2, c3, c4 = st.columns([3, 2, 1.5, 1.5])
                    c1.markdown(f"**{payload.get('purpose', 'Income Report')}**")
                    c1.caption(f"Owner: {payload.get('owner_name', '')} | Expires: {str(rep.get('expires_at', ''))[:19]} UTC")
                    c2.metric("Verified Avg / Mo", _fmt_inr(payload.get("monthly_average", 0)))
                    c3.metric("Threshold", payload.get("status_label", "—"))
                    c4.metric("Consistency", f"{float(payload.get('consistency_score', 0)):.1f}/100")

                    if payload.get("ai_summary"):
                        st.info(payload["ai_summary"])

                    bd = payload.get("source_breakdown", {})
                    if bd:
                        st.markdown("**Approved Monthly Income Breakdown:**")
                        cols = st.columns(len(bd))
                        for col, (k, v) in zip(cols, bd.items()):
                            col.metric(k.capitalize(), f"{_fmt_inr(v)}/mo")

                    st.caption(
                        f"Privacy check: {payload.get('excluded_transfer_count', 0)} internal transfer(s) excluded, "
                        f"{payload.get('excluded_duplicate_count', 0)} duplicate(s) removed, "
                        f"{payload.get('redacted_row_count', 0)} personal/unrelated row(s) omitted."
                    )

                    txs = payload.get("supporting_transactions", [])
                    if txs:
                        st.dataframe(pd.DataFrame(txs), width="stretch", hide_index=True)

                    b1, b2, b3 = st.columns(3)
                    if b1.button("Verify Signature (Authentic)", type="primary", key=f"ver_ok_{rep['id']}"):
                        try:
                            vr = client.verify_signature(
                                report_payload=payload,
                                signature_ed25519=rep["signature_ed25519"],
                                signing_public_key=rep["signing_public_key"],
                                claimed_payload_sha256=rep["payload_sha256"],
                            )
                            if vr["valid"]:
                                st.success(vr["message"])
                            else:
                                st.error(vr["message"])
                        except FinProofAPIError as exc:
                            st.error(exc.message)

                    if b2.button("Simulate Single-Digit Tamper", key=f"ver_tamper_{rep['id']}"):
                        tampered = copy.deepcopy(payload)
                        tampered["monthly_average"] = round(float(tampered.get("monthly_average", 0)) + 1.0, 2)
                        try:
                            vr = client.verify_signature(
                                report_payload=tampered,
                                signature_ed25519=rep["signature_ed25519"],
                                signing_public_key=rep["signing_public_key"],
                                claimed_payload_sha256=rep["payload_sha256"],
                            )
                            if vr["valid"]:
                                st.warning("Unexpectedly valid.")
                            else:
                                st.error(f"Tamper test caught alteration! {vr['verdict']}: {vr['message']}")
                        except FinProofAPIError as exc:
                            st.error(exc.message)

                    if b3.button("Download Signed PDF", key=f"ver_pdf_{rep['id']}"):
                        try:
                            pdf_bytes = client.download_report_pdf(rep["id"])
                            st.download_button(
                                "Save Redacted PDF",
                                data=pdf_bytes,
                                file_name=f"finproof_report_{rep['id'][:8]}.pdf",
                                mime="application/pdf",
                                key=f"ver_dl_{rep['id']}",
                            )
                        except FinProofAPIError as exc:
                            st.error(exc.message)

                    with st.expander("Inspect Raw Signed Payload & Verify Manually"):
                        _render_signature_verifier_tool(
                            prefill_payload=payload,
                            prefill_signature=rep["signature_ed25519"],
                            prefill_public_key=rep["signing_public_key"],
                            prefill_sha256=rep["payload_sha256"],
                            key_prefix=f"vrep_{rep['id'][:6]}",
                        )

    with tab_tok:
        st.subheader("Access Report via One-Time Share Token")
        token_input = st.text_input("Paste Share Access Token")
        if st.button("Load Shared Report", type="primary") and token_input.strip():
            try:
                rep = client.report_by_token(token_input.strip())
                st.success("Valid share token — report loaded.")
                st.json(rep.get("report_payload", {}))
            except FinProofAPIError as exc:
                st.error(exc.message)


def _render_admin_console() -> None:
    st.title("Administrator Console")
    st.warning(
        "Privacy Boundary Enforced: Administrator accounts can monitor metadata and "
        "verify the SHA-256 hash-chained audit log ONLY. Raw documents, decrypted files, "
        "and personal transaction contents are strictly blocked by RBAC."
    )

    client = _client()
    try:
        overview = client.admin_overview()
    except FinProofAPIError as exc:
        st.error(exc.message)
        return

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Registered Users", str(overview["total_users"]))
    c2.metric("Encrypted Documents", str(overview["total_encrypted_documents"]))
    c3.metric("Signed Reports", str(overview["total_signed_reports"]))
    c4.metric("Revoked Reports", str(overview["revoked_reports"]))

    integrity = overview.get("audit_chain_integrity", {})
    if integrity.get("valid"):
        st.success(
            f"Audit Log Hash Chain VALID — checked {integrity.get('checked_entries', 0)} sequential entries."
        )
    else:
        st.error(f"Audit Log Chain BROKEN: {integrity.get('reason', 'Unknown error')}")

    tab_audit, tab_users, tab_meta, tab_rbac = st.tabs(
        ["SHA-256 Audit Log", "Users", "Request & Report Metadata", "RBAC Isolation Check"]
    )

    with tab_audit:
        if st.button("Re-Verify SHA-256 Hash Chain", type="primary"):
            try:
                res = client.admin_verify_chain()
                if res["valid"]:
                    st.success(res["reason"])
                else:
                    st.error(res["reason"])
                st.json(res)
            except FinProofAPIError as exc:
                st.error(exc.message)

        try:
            logs = client.admin_audit_logs(limit=200)
            if logs:
                st.dataframe(
                    pd.DataFrame(logs)[["seq", "created_at", "actor_role", "action", "resource_type", "resource_id", "prev_hash", "entry_hash"]],
                    width="stretch",
                    hide_index=True,
                )
            else:
                st.info("No audit entries yet.")
        except FinProofAPIError as exc:
            st.error(exc.message)

    with tab_users:
        try:
            users = client.admin_users()
            if users:
                st.dataframe(pd.DataFrame(users), width="stretch", hide_index=True)
        except FinProofAPIError as exc:
            st.error(exc.message)

    with tab_meta:
        st.markdown("**Requests (Metadata Only — No Income Amounts Exposed)**")
        try:
            reqs = client.admin_requests()
            if reqs:
                st.dataframe(pd.DataFrame(reqs), width="stretch", hide_index=True)
        except FinProofAPIError as exc:
            st.error(exc.message)

        st.markdown("**Signed Reports (Metadata Only — No Financial Payloads Exposed)**")
        try:
            reps = client.admin_reports()
            if reps:
                st.dataframe(pd.DataFrame(reps), width="stretch", hide_index=True)
        except FinProofAPIError as exc:
            st.error(exc.message)

    with tab_rbac:
        st.markdown("**Live Proof: Admin Cannot Read Raw Financial Documents**")
        if st.button("Attempt Unauthorized Access to /api/documents"):
            try:
                client.list_documents()
                st.error("RBAC failure — Admin unexpectedly read documents!")
            except FinProofAPIError as exc:
                if exc.status_code == 403:
                    st.success(f"Blocked as expected (HTTP 403): {exc.message}")
                else:
                    st.warning(f"HTTP {exc.status_code}: {exc.message}")


def main() -> None:
    _init_session()
    _render_sidebar()

    user = st.session_state.get("user")
    if not user:
        _render_auth_screen()
        return

    role = user.get("role")
    if role == "owner":
        _render_owner_dashboard()
    elif role == "verifier":
        _render_verifier_dashboard()
    elif role == "admin":
        _render_admin_console()
    else:
        st.error(f"Unknown role: {role}")


if __name__ == "__main__":
    main()
