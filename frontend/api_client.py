from __future__ import annotations

from typing import Any

import requests


class FinProofAPIError(RuntimeError):
    """Raised when the FastAPI backend returns an error response."""

    def __init__(self, status_code: int, message: str) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.message = message


class FinProofClient:
    """Thin pure-Python HTTP client for the FinProof AI FastAPI backend."""

    def __init__(self, base_url: str, token: str | None = None, timeout: int = 45) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self.timeout = timeout

    def _headers(self) -> dict[str, str]:
        if self.token:
            return {"Authorization": f"Bearer {self.token}"}
        return {}

    def _request(self, method: str, path: str, **kwargs: Any) -> Any:
        url = f"{self.base_url}{path}"
        headers = {**self._headers(), **kwargs.pop("headers", {})}
        try:
            resp = requests.request(method, url, headers=headers, timeout=self.timeout, **kwargs)
        except requests.RequestException as exc:
            raise FinProofAPIError(0, f"Cannot reach backend at {self.base_url}: {exc}") from exc

        if resp.status_code >= 400:
            try:
                detail = resp.json().get("detail", resp.text)
            except Exception:
                detail = resp.text
            raise FinProofAPIError(resp.status_code, str(detail))

        if resp.headers.get("content-type", "").startswith("application/json"):
            return resp.json()
        return resp.content

    # --- Health & Public ---
    def health(self) -> dict[str, Any]:
        return self._request("GET", "/health")

    def public_key(self) -> dict[str, Any]:
        return self._request("GET", "/api/auth/public-key")

    # --- Auth ---
    def register(self, *, email: str, full_name: str, password: str, role: str, organization: str = "") -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/auth/register",
            json={
                "email": email,
                "full_name": full_name,
                "password": password,
                "role": role,
                "organization": organization,
            },
        )

    def login(self, *, email: str, password: str) -> dict[str, Any]:
        return self._request("POST", "/api/auth/login", json={"email": email, "password": password})

    def admin_login(self, *, email: str, password: str) -> dict[str, Any]:
        return self._request("POST", "/api/auth/admin-login", json={"email": email, "password": password})

    def me(self) -> dict[str, Any]:
        return self._request("GET", "/api/auth/me")

    # --- Requests ---
    def create_request(
        self,
        *,
        owner_email: str,
        purpose: str,
        min_monthly_income: float,
        period_months: int,
        notes: str = "",
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/requests",
            json={
                "owner_email": owner_email,
                "purpose": purpose,
                "min_monthly_income": min_monthly_income,
                "period_months": period_months,
                "notes": notes,
            },
        )

    def owner_requests(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/requests/owner")

    def verifier_requests(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/requests/verifier")

    def reject_request(self, request_id: str, reason: str) -> dict[str, Any]:
        return self._request("POST", f"/api/requests/{request_id}/reject", json={"reason": reason})

    # --- Documents (Owner) ---
    def upload_document(
        self,
        *,
        file_name: str,
        file_bytes: bytes,
        content_type: str,
        doc_type: str,
        request_id: str = "",
        account_label: str = "",
        account_number_hint: str = "",
        auto_extract: bool = True,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/documents/upload",
            files={"file": (file_name, file_bytes, content_type)},
            data={
                "doc_type": doc_type,
                "request_id": request_id,
                "account_label": account_label,
                "account_number_hint": account_number_hint,
                "auto_extract": str(auto_extract).lower(),
            },
        )

    def list_documents(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/documents")

    def document_transactions(self, document_id: str) -> list[dict[str, Any]]:
        return self._request("GET", f"/api/documents/{document_id}/transactions")

    def reextract_document(self, document_id: str) -> dict[str, Any]:
        return self._request("POST", f"/api/documents/{document_id}/extract")

    def download_redacted_source_pdf(self, document_id: str) -> bytes:
        return self._request("POST", f"/api/documents/{document_id}/redact-preview")

    def delete_document(self, document_id: str) -> dict[str, Any]:
        return self._request("DELETE", f"/api/documents/{document_id}")

    # --- Reconciliation & Approval (Owner) ---
    def run_reconciliation(
        self,
        *,
        request_id: str,
        document_ids: list[str],
        use_gemini: bool = True,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/reconciliation/run",
            json={
                "request_id": request_id,
                "document_ids": document_ids,
                "use_gemini": use_gemini,
            },
        )

    def list_reconciliations(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/reconciliation/mine")

    def approve_report(
        self,
        *,
        reconciliation_id: str,
        included_categories: list[str],
        included_transaction_ids: list[str] | None,
        redact_descriptions: bool,
        expiry_hours: int,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/reconciliation/approve",
            json={
                "reconciliation_id": reconciliation_id,
                "included_categories": included_categories,
                "included_transaction_ids": included_transaction_ids,
                "redact_descriptions": redact_descriptions,
                "expiry_hours": expiry_hours,
            },
        )

    # --- Reports ---
    def owner_reports(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/reports/owner")

    def verifier_reports(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/reports/verifier")

    def report_by_token(self, access_token: str) -> dict[str, Any]:
        return self._request("GET", f"/api/reports/shared/{access_token}")

    def download_report_pdf(self, report_id: str) -> bytes:
        return self._request("GET", f"/api/reports/{report_id}/pdf")

    def revoke_report(self, report_id: str) -> dict[str, Any]:
        return self._request("POST", f"/api/reports/{report_id}/revoke")

    def verify_signature(
        self,
        *,
        report_payload: dict[str, Any],
        signature_ed25519: str,
        signing_public_key: str | None = None,
        claimed_payload_sha256: str | None = None,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/reports/verify-signature",
            json={
                "report_payload": report_payload,
                "signature_ed25519": signature_ed25519,
                "signing_public_key": signing_public_key,
                "claimed_payload_sha256": claimed_payload_sha256,
            },
        )

    # --- Admin ---
    def admin_overview(self) -> dict[str, Any]:
        return self._request("GET", "/api/admin/overview")

    def admin_users(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/admin/users")

    def admin_requests(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/admin/requests")

    def admin_reports(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/admin/reports")

    def admin_audit_logs(self, limit: int = 200) -> list[dict[str, Any]]:
        return self._request("GET", f"/api/admin/audit-logs?limit={limit}")

    def admin_verify_chain(self) -> dict[str, Any]:
        return self._request("GET", "/api/admin/audit-logs/verify-chain")
