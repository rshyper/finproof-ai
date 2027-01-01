from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import pytest
from fastapi.testclient import TestClient

from backend.config import Settings, get_settings
from backend.db import get_repo
from backend.main import app
from backend.security import (
    build_audit_canonical_payload,
    compute_chain_entry_hash,
    generate_aes_key_b64,
    generate_ed25519_keypair_b64,
    generate_jwt_secret,
    verify_audit_chain,
)


class InMemoryTestRepository:
    """Isolated pytest-only repository implementing the exact SupabaseRepository interface."""

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}
        self.users: list[dict[str, Any]] = []
        self.requests: list[dict[str, Any]] = []
        self.documents: list[dict[str, Any]] = []
        self.transactions: list[dict[str, Any]] = []
        self.reconciliations: list[dict[str, Any]] = []
        self.reports: list[dict[str, Any]] = []
        self.audit_logs: list[dict[str, Any]] = []

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    # Storage
    def upload_encrypted_blob(self, storage_path: str, data: bytes) -> None:
        self.blobs[storage_path] = data

    def download_encrypted_blob(self, storage_path: str) -> bytes:
        return self.blobs[storage_path]

    def delete_encrypted_blob(self, storage_path: str) -> None:
        self.blobs.pop(storage_path, None)

    # Users
    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        for u in self.users:
            if u["email"].lower() == email.strip().lower():
                return dict(u)
        return None

    def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        for u in self.users:
            if u["id"] == user_id:
                return dict(u)
        return None

    def create_user(self, record: dict[str, Any]) -> dict[str, Any]:
        row = {"id": str(uuid.uuid4()), "created_at": self._now(), **record}
        self.users.append(row)
        return dict(row)

    def list_users_public(self) -> list[dict[str, Any]]:
        return [
            {k: u.get(k) for k in ("id", "email", "full_name", "role", "organization", "is_active", "created_at")}
            for u in self.users
        ]

    # Requests
    def create_request(self, record: dict[str, Any]) -> dict[str, Any]:
        row = {"id": str(uuid.uuid4()), "created_at": self._now(), "updated_at": self._now(), **record}
        self.requests.append(row)
        return dict(row)

    def get_request(self, request_id: str) -> dict[str, Any] | None:
        return next((dict(r) for r in self.requests if r["id"] == request_id), None)

    def list_requests_for_owner(self, owner_id: str, owner_email: str) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self.requests
            if r.get("owner_id") == owner_id or r["owner_email"].lower() == owner_email.lower()
        ]

    def list_requests_for_verifier(self, verifier_id: str) -> list[dict[str, Any]]:
        return [dict(r) for r in self.requests if r["verifier_id"] == verifier_id]

    def list_all_requests_summary(self) -> list[dict[str, Any]]:
        keys = ("id", "verifier_id", "owner_id", "purpose", "period_months", "status", "created_at", "updated_at")
        return [{k: r.get(k) for k in keys} for r in self.requests]

    def update_request(self, request_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        for r in self.requests:
            if r["id"] == request_id:
                r.update(updates)
                r["updated_at"] = self._now()
                return dict(r)
        raise KeyError(request_id)

    # Documents
    def create_document(self, record: dict[str, Any]) -> dict[str, Any]:
        row = {"id": record.get("id") or str(uuid.uuid4()), "uploaded_at": self._now(), **record}
        self.documents.append(row)
        return dict(row)

    def get_document(self, document_id: str) -> dict[str, Any] | None:
        return next((dict(d) for d in self.documents if d["id"] == document_id), None)

    def list_documents_for_owner(self, owner_id: str, request_id: str | None = None) -> list[dict[str, Any]]:
        return [
            dict(d)
            for d in self.documents
            if d["owner_id"] == owner_id and (request_id is None or d.get("request_id") == request_id)
        ]

    def update_document(self, document_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        for d in self.documents:
            if d["id"] == document_id:
                d.update(updates)
                return dict(d)
        raise KeyError(document_id)

    def delete_document(self, document_id: str) -> None:
        self.documents = [d for d in self.documents if d["id"] != document_id]
        self.transactions = [t for t in self.transactions if t["document_id"] != document_id]

    def count_documents(self) -> int:
        return len(self.documents)

    # Transactions
    def replace_transactions_for_document(self, document_id: str, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        self.transactions = [t for t in self.transactions if t["document_id"] != document_id]
        inserted = []
        for r in rows:
            item = {"id": str(uuid.uuid4()), "created_at": self._now(), **r}
            self.transactions.append(item)
            inserted.append(dict(item))
        return inserted

    def list_transactions_for_documents(self, owner_id: str, document_ids: list[str]) -> list[dict[str, Any]]:
        id_set = set(document_ids)
        return [dict(t) for t in self.transactions if t["owner_id"] == owner_id and t["document_id"] in id_set]

    def update_transactions_bulk(self, updates_by_id: dict[str, dict[str, Any]]) -> None:
        for t in self.transactions:
            if t["id"] in updates_by_id:
                t.update(updates_by_id[t["id"]])

    # Reconciliations
    def create_reconciliation(self, record: dict[str, Any]) -> dict[str, Any]:
        row = {"id": str(uuid.uuid4()), "created_at": self._now(), **record}
        self.reconciliations.append(row)
        return dict(row)

    def get_reconciliation(self, reconciliation_id: str) -> dict[str, Any] | None:
        return next((dict(r) for r in self.reconciliations if r["id"] == reconciliation_id), None)

    def list_reconciliations_for_owner(self, owner_id: str, request_id: str | None = None) -> list[dict[str, Any]]:
        return [
            dict(r)
            for r in self.reconciliations
            if r["owner_id"] == owner_id and (request_id is None or r.get("request_id") == request_id)
        ]

    # Reports
    def create_report(self, record: dict[str, Any]) -> dict[str, Any]:
        row = {"id": record.get("id") or str(uuid.uuid4()), "approved_at": self._now(), **record}
        self.reports.append(row)
        return dict(row)

    def get_report(self, report_id: str) -> dict[str, Any] | None:
        return next((dict(r) for r in self.reports if r["id"] == report_id), None)

    def get_report_by_token_hash(self, token_hash: str) -> dict[str, Any] | None:
        return next((dict(r) for r in self.reports if r["access_token_hash"] == token_hash), None)

    def list_reports_for_owner(self, owner_id: str) -> list[dict[str, Any]]:
        return [dict(r) for r in self.reports if r["owner_id"] == owner_id]

    def list_reports_for_verifier(self, verifier_id: str) -> list[dict[str, Any]]:
        return [dict(r) for r in self.reports if r["verifier_id"] == verifier_id]

    def list_all_reports_metadata(self) -> list[dict[str, Any]]:
        keys = ("id", "request_id", "owner_id", "verifier_id", "payload_sha256", "is_revoked", "expires_at", "approved_at", "revoked_at")
        return [{k: r.get(k) for k in keys} for r in self.reports]

    def update_report(self, report_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        for r in self.reports:
            if r["id"] == report_id:
                r.update(updates)
                return dict(r)
        raise KeyError(report_id)

    # Audit log
    def append_audit(
        self,
        *,
        actor_id: str | None,
        actor_role: str,
        action: str,
        resource_type: str,
        resource_id: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        ts = self._now()
        canonical_payload = build_audit_canonical_payload(
            actor_id=actor_id,
            actor_role=actor_role,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            metadata=metadata or {},
            timestamp_iso=ts,
        )
        prev_hash = self.audit_logs[-1]["entry_hash"] if self.audit_logs else "GENESIS"
        entry = {
            "seq": len(self.audit_logs) + 1,
            "id": str(uuid.uuid4()),
            "actor_id": actor_id,
            "actor_role": actor_role,
            "action": action,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "metadata": metadata or {},
            "canonical_payload": canonical_payload,
            "prev_hash": prev_hash,
            "entry_hash": compute_chain_entry_hash(prev_hash, canonical_payload),
            "created_at": ts,
        }
        self.audit_logs.append(entry)
        return dict(entry)

    def list_audit_logs(self, limit: int = 200) -> list[dict[str, Any]]:
        return list(reversed(self.audit_logs))[:limit]

    def list_all_audit_logs_ascending(self) -> list[dict[str, Any]]:
        return list(self.audit_logs)

    def verify_audit_integrity(self) -> dict[str, Any]:
        return verify_audit_chain(self.audit_logs)


@pytest.fixture()
def test_settings() -> Settings:
    priv, pub = generate_ed25519_keypair_b64()
    return Settings(
        app_name="FinProof AI Test",
        app_env="test",
        supabase_url="https://test.supabase.co",
        supabase_service_role_key="test-key",
        jwt_secret=generate_jwt_secret(),
        aes_master_key=generate_aes_key_b64(),
        ed25519_private_key=priv,
        ed25519_public_key=pub,
        gemini_api_key="",
        enable_paddle_ocr=False,
    )


@pytest.fixture()
def fake_repo() -> InMemoryTestRepository:
    return InMemoryTestRepository()


@pytest.fixture()
def api_client(fake_repo: InMemoryTestRepository, test_settings: Settings):
    app.dependency_overrides[get_repo] = lambda: fake_repo
    app.dependency_overrides[get_settings] = lambda: test_settings
    with TestClient(app) as client:
        yield client
    app.dependency_overrides.clear()
