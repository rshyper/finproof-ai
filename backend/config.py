from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict

_ROOT_ENV = Path(__file__).resolve().parents[1] / ".env"


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    model_config = SettingsConfigDict(
        env_file=str(_ROOT_ENV),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "FinProof AI"
    app_env: str = "development"
    cors_origins: str = "http://localhost:8501,http://127.0.0.1:8501"

    # Supabase (required at runtime)
    supabase_url: str = ""
    supabase_anon_key: str = ""
    supabase_service_role_key: str = ""
    supabase_storage_bucket: str = "finproof-documents"

    # Security & Cryptography
    jwt_secret: str = ""
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 120
    aes_master_key: str = ""
    ed25519_private_key: str = ""
    ed25519_public_key: str = ""

    # AI (Gemini API)
    gemini_api_key: str = ""
    gemini_model: str = "gemini-3.5-flash-lite"

    # OCR
    enable_paddle_ocr: bool = True

    # Report access defaults
    default_report_expiry_hours: int = 168

    @property
    def cors_origin_list(self) -> list[str]:
        origins = [o.strip() for o in self.cors_origins.split(",") if o.strip()]
        return origins or ["http://localhost:8501"]

    def validate_runtime(self) -> list[str]:
        missing: list[str] = []
        if not self.supabase_url:
            missing.append("SUPABASE_URL")
        if not self.supabase_service_role_key:
            missing.append("SUPABASE_SERVICE_ROLE_KEY")
        if not self.jwt_secret or self.jwt_secret.startswith("replace-with"):
            missing.append("JWT_SECRET")
        if not self.aes_master_key or self.aes_master_key.startswith("replace-with"):
            missing.append("AES_MASTER_KEY")
        if not self.ed25519_private_key or self.ed25519_private_key.startswith("replace-with"):
            missing.append("ED25519_PRIVATE_KEY")
        if not self.ed25519_public_key or self.ed25519_public_key.startswith("replace-with"):
            missing.append("ED25519_PUBLIC_KEY")
        return missing


@lru_cache
def get_settings() -> Settings:
    return Settings()
