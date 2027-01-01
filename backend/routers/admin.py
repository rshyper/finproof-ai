from __future__ import annotations

from collections import Counter

from fastapi import APIRouter, Depends, Query

from backend.db import SupabaseRepository, get_repo
from backend.security import require_roles

router = APIRouter(prefix="/api/admin", tags=["Administrator Monitoring (Metadata Only)"])


@router.get("/overview")
def admin_system_overview(
    user: dict = Depends(require_roles("admin")),
    repo: SupabaseRepository = Depends(get_repo),
) -> dict:
    users = repo.list_users_public()
    requests_meta = repo.list_all_requests_summary()
    reports_meta = repo.list_all_reports_metadata()
    doc_count = repo.count_documents()
    integrity = repo.verify_audit_integrity()

    role_counts = dict(Counter(u["role"] for u in users))
    request_status_counts = dict(Counter(r["status"] for r in requests_meta))
    revoked_reports = sum(1 for r in reports_meta if r.get("is_revoked"))

    return {
        "total_users": len(users),
        "users_by_role": role_counts,
        "total_encrypted_documents": doc_count,
        "total_requests": len(requests_meta),
        "requests_by_status": request_status_counts,
        "total_signed_reports": len(reports_meta),
        "revoked_reports": revoked_reports,
        "audit_chain_integrity": integrity,
        "privacy_notice": (
            "Administrator accounts are strictly restricted to system metadata and "
            "hash-chained audit logs. Access to raw financial documents and transaction "
            "contents is blocked by RBAC."
        ),
    }


@router.get("/users")
def admin_list_users(
    user: dict = Depends(require_roles("admin")),
    repo: SupabaseRepository = Depends(get_repo),
) -> list[dict]:
    return repo.list_users_public()


@router.get("/requests")
def admin_list_requests_metadata(
    user: dict = Depends(require_roles("admin")),
    repo: SupabaseRepository = Depends(get_repo),
) -> list[dict]:
    return repo.list_all_requests_summary()


@router.get("/reports")
def admin_list_reports_metadata(
    user: dict = Depends(require_roles("admin")),
    repo: SupabaseRepository = Depends(get_repo),
) -> list[dict]:
    return repo.list_all_reports_metadata()


@router.get("/audit-logs")
def admin_list_audit_logs(
    limit: int = Query(default=200, ge=1, le=1000),
    user: dict = Depends(require_roles("admin")),
    repo: SupabaseRepository = Depends(get_repo),
) -> list[dict]:
    return repo.list_audit_logs(limit=limit)


@router.get("/audit-logs/verify-chain")
def admin_verify_audit_chain(
    user: dict = Depends(require_roles("admin")),
    repo: SupabaseRepository = Depends(get_repo),
) -> dict:
    return repo.verify_audit_integrity()
