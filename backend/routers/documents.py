from __future__ import annotations

import os
import re
import uuid

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.responses import Response

from backend.config import Settings, get_settings
from backend.db import SupabaseRepository, get_repo
from backend.security import (
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    mask_account_number,
    require_roles,
    sha256_hex,
)
from backend.services.extractor import extract_document_transactions
from backend.services.redactor import redact_sensitive_text_in_pdf

router = APIRouter(prefix="/api/documents", tags=["Documents (Owner Only)"])

_ALLOWED_EXTENSIONS = (".pdf", ".png", ".jpg", ".jpeg")
_ALLOWED_DOC_TYPES = ("bank_statement", "salary_slip", "invoice")
_MAX_UPLOAD_BYTES = 20 * 1024 * 1024  # 20 MB


def _sanitize_filename(raw_name: str | None) -> str:
    base = os.path.basename((raw_name or "document.pdf").replace("\\", "/")).strip()
    cleaned = re.sub(r"[^A-Za-z0-9._\- ]+", "_", base).strip(" ._")
    return cleaned[:120] or "document.pdf"


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_document(
    file: UploadFile = File(...),
    doc_type: str = Form(...),
    request_id: str = Form(default=""),
    account_label: str = Form(default=""),
    account_number_hint: str = Form(default=""),
    auto_extract: bool = Form(default=True),
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
    settings: Settings = Depends(get_settings),
) -> dict:
    if doc_type not in _ALLOWED_DOC_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"doc_type must be one of {_ALLOWED_DOC_TYPES}.",
        )
    filename = _sanitize_filename(file.filename)
    if not filename.lower().endswith(_ALLOWED_EXTENSIONS):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only PDF, PNG, JPG, and JPEG files are supported.",
        )

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Uploaded file is empty.")
    if len(raw_bytes) > _MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, detail="File exceeds 20 MB limit.")
    if filename.lower().endswith(".pdf") and not raw_bytes.startswith(b"%PDF-"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is not a valid readable PDF (invalid PDF header).",
        )

    clean_req_id = request_id.strip() or None
    if clean_req_id:
        req_row = repo.get_request(clean_req_id)
        if not req_row or (
            req_row.get("owner_id") != user["id"] and req_row["owner_email"].lower() != user["email"].lower()
        ):
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Invalid request_id for this owner.")

    # Encrypt file at rest using AES-256-GCM bound to owner_id + doc_uuid via AAD
    doc_key = str(uuid.uuid4())
    aad = f"{user['id']}:{doc_key}".encode("utf-8")
    ciphertext, nonce_b64 = encrypt_aes_gcm(raw_bytes, settings.aes_master_key, aad=aad)
    storage_path = f"owners/{user['id']}/{doc_key}.enc"
    file_hash = sha256_hex(raw_bytes)

    repo.upload_encrypted_blob(storage_path, ciphertext)

    doc_row = repo.create_document(
        {
            "id": doc_key,
            "owner_id": user["id"],
            "request_id": clean_req_id,
            "filename": filename,
            "doc_type": doc_type,
            "account_label": account_label.strip() or doc_type.replace("_", " ").title(),
            "account_number_masked": mask_account_number(account_number_hint) if account_number_hint else "XXXX-0000",
            "storage_path": storage_path,
            "encryption_nonce": nonce_b64,
            "file_sha256": file_hash,
            "size_bytes": len(raw_bytes),
            "content_type": file.content_type or "application/pdf",
            "extraction_status": "uploaded",
            "extraction_method": "",
            "extracted_row_count": 0,
        }
    )

    warnings: list[str] = []
    if auto_extract:
        try:
            result = extract_document_transactions(
                file_bytes=raw_bytes,
                filename=filename,
                doc_type=doc_type,
                account_number_hint=account_number_hint,
                enable_paddle_ocr=settings.enable_paddle_ocr,
            )
        except (ValueError, RuntimeError) as exc:
            # Clean up stored blob & record if file is corrupted or OCR runtime is missing
            try:
                repo.delete_encrypted_blob(storage_path)
            except Exception:
                pass
            repo.delete_document(doc_row["id"])
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        warnings = result.warnings
        tx_records = [
            {
                "document_id": doc_row["id"],
                "owner_id": user["id"],
                "tx_date": r["tx_date"],
                "description": r["description"],
                "amount": r["amount"],
                "direction": r["direction"],
                "category": r["category"],
                "account_number_masked": r["account_number_masked"],
                "reference_id": r["reference_id"],
                "row_hash": r["row_hash"],
            }
            for r in result.rows
        ]
        repo.replace_transactions_for_document(doc_row["id"], tx_records)
        ex_status = "ocr_extracted" if result.method == "paddleocr" else "extracted"
        doc_row = repo.update_document(
            doc_row["id"],
            {
                "extraction_status": ex_status,
                "extraction_method": result.method,
                "extracted_row_count": len(tx_records),
                "account_number_masked": result.account_number_masked,
            },
        )

    repo.append_audit(
        actor_id=user["id"],
        actor_role=user["role"],
        action="document.uploaded",
        resource_type="document",
        resource_id=doc_row["id"],
        metadata={
            "doc_type": doc_type,
            "size_bytes": len(raw_bytes),
            "encrypted": "AES-256-GCM",
            "extraction_status": doc_row["extraction_status"],
            "row_count": doc_row["extracted_row_count"],
        },
    )
    return {
        "document": _safe_doc_metadata(doc_row),
        "warnings": warnings,
    }


def _safe_doc_metadata(doc_row: dict) -> dict:
    # Never expose internal storage paths or AES nonces in API responses
    return {
        k: v
        for k, v in doc_row.items()
        if k not in ("storage_path", "encryption_nonce")
    }


@router.get("")
def list_my_documents(
    request_id: str | None = None,
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
) -> list[dict]:
    docs = repo.list_documents_for_owner(user["id"], request_id=request_id)
    return [_safe_doc_metadata(d) for d in docs]


@router.post("/{document_id}/extract")
def reextract_document(
    document_id: str,
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
    settings: Settings = Depends(get_settings),
) -> dict:
    doc_row = repo.get_document(document_id)
    if not doc_row or doc_row["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")

    ciphertext = repo.download_encrypted_blob(doc_row["storage_path"])
    aad = f"{user['id']}:{doc_row['id']}".encode("utf-8")
    raw_bytes = decrypt_aes_gcm(ciphertext, doc_row["encryption_nonce"], settings.aes_master_key, aad=aad)

    try:
        result = extract_document_transactions(
            file_bytes=raw_bytes,
            filename=doc_row["filename"],
            doc_type=doc_row["doc_type"],
            account_number_hint=doc_row.get("account_number_masked", ""),
            enable_paddle_ocr=settings.enable_paddle_ocr,
        )
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    tx_records = [
        {
            "document_id": doc_row["id"],
            "owner_id": user["id"],
            "tx_date": r["tx_date"],
            "description": r["description"],
            "amount": r["amount"],
            "direction": r["direction"],
            "category": r["category"],
            "account_number_masked": r["account_number_masked"],
            "reference_id": r["reference_id"],
            "row_hash": r["row_hash"],
        }
        for r in result.rows
    ]
    repo.replace_transactions_for_document(doc_row["id"], tx_records)
    updated = repo.update_document(
        doc_row["id"],
        {
            "extraction_status": "ocr_extracted" if result.method == "paddleocr" else "extracted",
            "extraction_method": result.method,
            "extracted_row_count": len(tx_records),
            "account_number_masked": result.account_number_masked,
        },
    )
    repo.append_audit(
        actor_id=user["id"],
        actor_role=user["role"],
        action="document.extracted",
        resource_type="document",
        resource_id=document_id,
        metadata={"method": result.method, "row_count": len(tx_records)},
    )
    return {"document": _safe_doc_metadata(updated), "warnings": result.warnings}


@router.get("/{document_id}/transactions")
def get_document_transactions(
    document_id: str,
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
) -> list[dict]:
    doc_row = repo.get_document(document_id)
    if not doc_row or doc_row["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")
    return repo.list_transactions_for_documents(user["id"], [document_id])


@router.post("/{document_id}/redact-preview")
def download_redacted_source_pdf(
    document_id: str,
    sensitive_terms: list[str] = [],
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
    settings: Settings = Depends(get_settings),
) -> Response:
    doc_row = repo.get_document(document_id)
    if not doc_row or doc_row["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")
    if not doc_row["filename"].lower().endswith(".pdf"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Direct PDF redaction supports PDF files only.")

    ciphertext = repo.download_encrypted_blob(doc_row["storage_path"])
    aad = f"{user['id']}:{doc_row['id']}".encode("utf-8")
    raw_bytes = decrypt_aes_gcm(ciphertext, doc_row["encryption_nonce"], settings.aes_master_key, aad=aad)

    # Auto-include personal debit descriptions for permanent scrubbing
    txs = repo.list_transactions_for_documents(user["id"], [document_id])
    auto_terms = list(sensitive_terms) + [
        t["description"] for t in txs if t.get("direction") == "debit" or t.get("category") == "personal_expense"
    ]
    redacted_bytes = redact_sensitive_text_in_pdf(raw_bytes, auto_terms)
    safe_dl_name = _sanitize_filename(f"redacted_{doc_row['filename']}")
    repo.append_audit(
        actor_id=user["id"],
        actor_role=user["role"],
        action="document.redact_previewed",
        resource_type="document",
        resource_id=document_id,
    )
    return Response(
        content=redacted_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{safe_dl_name}"'},
    )


@router.delete("/{document_id}", status_code=status.HTTP_200_OK)
def delete_document(
    document_id: str,
    user: dict = Depends(require_roles("owner")),
    repo: SupabaseRepository = Depends(get_repo),
) -> dict:
    doc_row = repo.get_document(document_id)
    if not doc_row or doc_row["owner_id"] != user["id"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found.")
    try:
        repo.delete_encrypted_blob(doc_row["storage_path"])
    except Exception:
        pass
    repo.delete_document(document_id)
    repo.append_audit(
        actor_id=user["id"],
        actor_role=user["role"],
        action="document.deleted",
        resource_type="document",
        resource_id=document_id,
    )
    return {"deleted": True, "id": document_id}
