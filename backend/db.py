from __future__ import annotations

import uuid
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any

from fastapi import HTTPException, status
from supabase import Client, create_client

from backend.config import Settings, get_settings
from backend.security import (
    build_audit_canonical_payload,
    compute_chain_entry_hash,
    verify_audit_chain,
)


def _is_valid_uuid(value: str | None) -> bool:
    if not value:
        return False
    try:
        uuid.UUID(str(value))
        return True
    except (ValueError, AttributeError, TypeError):
        return False


class SupabaseRepository:
    """Data & encrypted storage repository backed by Supabase PostgreSQL + Private Storage."""

    def __init__(self, client: Client, bucket_name: str) -> None:
        self.client = client
        self.bucket = bucket_name

    # --- Storage (AES-256-GCM ciphertext blobs only) ---
    def upload_encrypted_blob(self, storage_path: str, data: bytes) -> None:
        self.client.storage.from_(self.bucket).upload(
            path=storage_path,
            file=data,
            file_options={
                "content-type": "application/octet-stream",
                "upsert": "true",
            },
        )

    def download_encrypted_blob(self, storage_path: str) -> bytes:
        return self.client.storage.from_(self.bucket).download(storage_path)

    def delete_encrypted_blob(self, storage_path: str) -> None:
        self.client.storage.from_(self.bucket).remove([storage_path])

    # --- Users ---
    def get_user_by_email(self, email: str) -> dict[str, Any] | None:
        res = self.client.table("users").select("*").ilike("email", email.strip()).limit(1).execute()
        return res.data[0] if res.data else None

    def get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        if not _is_valid_uuid(user_id):
            return None
        res = self.client.table("users").select("*").eq("id", user_id).limit(1).execute()
        return res.data[0] if res.data else None

    def create_user(self, record: dict[str, Any]) -> dict[str, Any]:
        res = self.client.table("users").insert(record).execute()
        return res.data[0]

    def list_users_public(self) -> list[dict[str, Any]]:
        res = (
            self.client.table("users")
            .select("id,email,full_name,role,organization,is_active,created_at")
            .order("created_at", desc=True)
            .execute()
        )
        return res.data or []

    # --- Verification Requests ---
    def create_request(self, record: dict[str, Any]) -> dict[str, Any]:
        res = self.client.table("verification_requests").insert(record).execute()
        return res.data[0]

    def get_request(self, request_id: str) -> dict[str, Any] | None:
        if not _is_valid_uuid(request_id):
            return None
        res = self.client.table("verification_requests").select("*").eq("id", request_id).limit(1).execute()
        return res.data[0] if res.data else None

    def list_requests_for_owner(self, owner_id: str, owner_email: str) -> list[dict[str, Any]]:
        by_id = self.client.table("verification_requests").select("*").eq("owner_id", owner_id).execute().data or []
        by_email = (
            self.client.table("verification_requests")
            .select("*")
            .ilike("owner_email", owner_email.strip())
            .execute()
            .data
            or []
        )
        merged = {r["id"]: r for r in by_id + by_email}
        return sorted(merged.values(), key=lambda x: x.get("created_at", ""), reverse=True)

    def list_requests_for_verifier(self, verifier_id: str) -> list[dict[str, Any]]:
        res = (
            self.client.table("verification_requests")
            .select("*")
            .eq("verifier_id", verifier_id)
            .order("created_at", desc=True)
            .execute()
        )
        return res.data or []

    def list_all_requests_summary(self) -> list[dict[str, Any]]:
        # Admin gets metadata only (no financial docs or transaction rows)
        res = (
            self.client.table("verification_requests")
            .select("id,verifier_id,owner_id,purpose,period_months,status,created_at,updated_at")
            .order("created_at", desc=True)
            .execute()
        )
        return res.data or []

    def update_request(self, request_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        updates = {**updates, "updated_at": datetime.now(timezone.utc).isoformat()}
        res = self.client.table("verification_requests").update(updates).eq("id", request_id).execute()
        return res.data[0]

    # --- Documents ---
    def create_document(self, record: dict[str, Any]) -> dict[str, Any]:
        res = self.client.table("documents").insert(record).execute()
        return res.data[0]

    def get_document(self, document_id: str) -> dict[str, Any] | None:
        if not _is_valid_uuid(document_id):
            return None
        res = self.client.table("documents").select("*").eq("id", document_id).limit(1).execute()
        return res.data[0] if res.data else None

    def list_documents_for_owner(self, owner_id: str, request_id: str | None = None) -> list[dict[str, Any]]:
        q = self.client.table("documents").select("*").eq("owner_id", owner_id)
        if request_id:
            q = q.eq("request_id", request_id)
        return q.order("uploaded_at", desc=True).execute().data or []

    def update_document(self, document_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        res = self.client.table("documents").update(updates).eq("id", document_id).execute()
        return res.data[0]

    def delete_document(self, document_id: str) -> None:
        self.client.table("documents").delete().eq("id", document_id).execute()

    def count_documents(self) -> int:
        res = self.client.table("documents").select("id", count="exact").execute()
        return int(res.count or len(res.data or []))

    # --- Transactions ---
    def replace_transactions_for_document(
        self, document_id: str, rows: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        self.client.table("transactions").delete().eq("document_id", document_id).execute()
        if not rows:
            return []
        res = self.client.table("transactions").insert(rows).execute()
        return res.data or []

    def list_transactions_for_documents(self, owner_id: str, document_ids: list[str]) -> list[dict[str, Any]]:
        if not document_ids:
            return []
        res = (
            self.client.table("transactions")
            .select("*")
            .eq("owner_id", owner_id)
            .in_("document_id", document_ids)
            .order("tx_date", desc=False)
            .execute()
        )
        return res.data or []

    def update_transactions_bulk(self, updates_by_id: dict[str, dict[str, Any]]) -> None:
        for tx_id, payload in updates_by_id.items():
            self.client.table("transactions").update(payload).eq("id", tx_id).execute()

    # --- Reconciliation Runs ---
    def create_reconciliation(self, record: dict[str, Any]) -> dict[str, Any]:
        res = self.client.table("reconciliation_runs").insert(record).execute()
        return res.data[0]

    def get_reconciliation(self, reconciliation_id: str) -> dict[str, Any] | None:
        if not _is_valid_uuid(reconciliation_id):
            return None
        res = (
            self.client.table("reconciliation_runs")
            .select("*")
            .eq("id", reconciliation_id)
            .limit(1)
            .execute()
        )
        return res.data[0] if res.data else None

    def list_reconciliations_for_owner(self, owner_id: str, request_id: str | None = None) -> list[dict[str, Any]]:
        q = self.client.table("reconciliation_runs").select("*").eq("owner_id", owner_id)
        if request_id:
            q = q.eq("request_id", request_id)
        return q.order("created_at", desc=True).execute().data or []

    # --- Verification Reports ---
    def create_report(self, record: dict[str, Any]) -> dict[str, Any]:
        res = self.client.table("verification_reports").insert(record).execute()
        return res.data[0]

    def get_report(self, report_id: str) -> dict[str, Any] | None:
        if not _is_valid_uuid(report_id):
            return None
        res = self.client.table("verification_reports").select("*").eq("id", report_id).limit(1).execute()
        return res.data[0] if res.data else None

    def get_report_by_token_hash(self, token_hash: str) -> dict[str, Any] | None:
        res = (
            self.client.table("verification_reports")
            .select("*")
            .eq("access_token_hash", token_hash)
            .limit(1)
            .execute()
        )
        return res.data[0] if res.data else None

    def list_reports_for_owner(self, owner_id: str) -> list[dict[str, Any]]:
        return (
            self.client.table("verification_reports")
            .select("*")
            .eq("owner_id", owner_id)
            .order("approved_at", desc=True)
            .execute()
            .data
            or []
        )

    def list_reports_for_verifier(self, verifier_id: str) -> list[dict[str, Any]]:
        return (
            self.client.table("verification_reports")
            .select("*")
            .eq("verifier_id", verifier_id)
            .order("approved_at", desc=True)
            .execute()
            .data
            or []
        )

    def list_all_reports_metadata(self) -> list[dict[str, Any]]:
        return (
            self.client.table("verification_reports")
            .select("id,request_id,owner_id,verifier_id,payload_sha256,is_revoked,expires_at,approved_at,revoked_at")
            .order("approved_at", desc=True)
            .execute()
            .data
            or []
        )

    def update_report(self, report_id: str, updates: dict[str, Any]) -> dict[str, Any]:
        res = self.client.table("verification_reports").update(updates).eq("id", report_id).execute()
        return res.data[0]

    # --- Tamper-Evident Audit Log (Hash-chained via Postgres RPC) ---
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
        timestamp_iso = datetime.now(timezone.utc).isoformat()
        meta = metadata or {}
        canonical_payload = build_audit_canonical_payload(
            actor_id=actor_id,
            actor_role=actor_role,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            metadata=meta,
            timestamp_iso=timestamp_iso,
        )
        res = self.client.rpc(
            "append_audit_log",
            {
                "p_actor_id": actor_id,
                "p_actor_role": actor_role,
                "p_action": action,
                "p_resource_type": resource_type,
                "p_resource_id": resource_id,
                "p_metadata": meta,
                "p_canonical_payload": canonical_payload,
            },
        ).execute()
        if isinstance(res.data, list):
            return res.data[0]
        return res.data

    def list_audit_logs(self, limit: int = 200) -> list[dict[str, Any]]:
        res = (
            self.client.table("audit_logs")
            .select("*")
            .order("seq", desc=True)
            .limit(limit)
            .execute()
        )
        return res.data or []

    def list_all_audit_logs_ascending(self) -> list[dict[str, Any]]:
        res = self.client.table("audit_logs").select("*").order("seq", desc=False).execute()
        return res.data or []

    def verify_audit_integrity(self) -> dict[str, Any]:
        return verify_audit_chain(self.list_all_audit_logs_ascending())


@lru_cache
def _create_supabase_client(url: str, service_role_key: str) -> Client:
    return create_client(url, service_role_key)


def get_repo() -> SupabaseRepository:
    settings: Settings = get_settings()
    if not settings.supabase_url or not settings.supabase_service_role_key:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Supabase is not configured. Set SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY "
                "in .env and run supabase/schema.sql in your Supabase project."
            ),
        )
    client = _create_supabase_client(settings.supabase_url, settings.supabase_service_role_key)
    return SupabaseRepository(client, settings.supabase_storage_bucket)
