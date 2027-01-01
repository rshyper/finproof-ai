from __future__ import annotations

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.config import get_settings
from backend.routers import admin, auth, documents, reconciliation, reports, requests

settings = get_settings()

app = FastAPI(
    title="FinProof AI API",
    description=(
        "Privacy-Preserving Financial Verification with Explainable Income Reconciliation. "
        "Pure-Python FastAPI backend backed by Supabase, AES-256-GCM, SHA-256 hash-chained "
        "audit logs, and Ed25519 digital signatures."
    ),
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(requests.router)
app.include_router(documents.router)
app.include_router(reconciliation.router)
app.include_router(reports.router)
app.include_router(admin.router)


@app.get("/", tags=["Health"])
def root() -> dict:
    return {
        "service": settings.app_name,
        "status": "ok",
        "docs_url": "/docs",
    }


@app.get("/health", tags=["Health"])
def health() -> dict:
    missing = settings.validate_runtime()
    return {
        "status": "ok" if not missing else "configuration_incomplete",
        "environment": settings.app_env,
        "missing_env_vars": missing,
        "paddle_ocr_enabled": settings.enable_paddle_ocr,
        "gemini_configured": bool(settings.gemini_api_key and not settings.gemini_api_key.startswith("your-")),
    }
