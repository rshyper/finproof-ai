from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import bcrypt
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from backend.config import Settings, get_settings

bearer_scheme = HTTPBearer(auto_error=False)


# -----------------------------------------------------------------------------
# Key Generation Helpers (used by scripts/generate_keys.py and tests)
# -----------------------------------------------------------------------------
def generate_jwt_secret() -> str:
    return secrets.token_hex(32)


def generate_aes_key_b64() -> str:
    return base64.b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii")


def generate_ed25519_keypair_b64() -> tuple[str, str]:
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    priv_raw = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return (
        base64.b64encode(priv_raw).decode("ascii"),
        base64.b64encode(pub_raw).decode("ascii"),
    )


# -----------------------------------------------------------------------------
# Password Hashing (bcrypt)
# -----------------------------------------------------------------------------
def hash_password(password: str) -> str:
    pw_bytes = password.encode("utf-8")
    if len(pw_bytes) > 72:
        raise ValueError("Password must not exceed 72 UTF-8 bytes.")
    return bcrypt.hashpw(pw_bytes, bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("utf-8"))
    except Exception:
        return False


# -----------------------------------------------------------------------------
# Hashing & Canonical Serialization (SHA-256)
# -----------------------------------------------------------------------------
def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, default=str).encode("utf-8")


def canonical_json_str(obj: Any) -> str:
    return canonical_json_bytes(obj).decode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def build_audit_canonical_payload(
    *,
    actor_id: str | None,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    metadata: dict[str, Any],
    timestamp_iso: str,
) -> str:
    return canonical_json_str(
        {
            "action": action,
            "actor_id": actor_id or "",
            "actor_role": actor_role,
            "metadata": metadata or {},
            "resource_id": resource_id or "",
            "resource_type": resource_type,
            "timestamp": timestamp_iso,
        }
    )


def compute_chain_entry_hash(prev_hash: str, canonical_payload: str) -> str:
    return sha256_hex(f"{prev_hash}|{canonical_payload}")


def verify_audit_chain(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Verify sequential SHA-256 hash-chain integrity across ordered audit entries."""
    ordered = sorted(entries, key=lambda r: int(r.get("seq", 0)))
    expected_prev = "GENESIS"
    for row in ordered:
        seq = row.get("seq")
        actual_prev = row.get("prev_hash")
        canonical_payload = row.get("canonical_payload", "")
        actual_hash = row.get("entry_hash")

        if actual_prev != expected_prev:
            return {
                "valid": False,
                "checked_entries": len(ordered),
                "broken_at_seq": seq,
                "reason": f"prev_hash mismatch at seq {seq}: expected {expected_prev[:12]}..., got {str(actual_prev)[:12]}...",
            }

        recomputed = compute_chain_entry_hash(actual_prev, canonical_payload)
        if actual_hash != recomputed:
            return {
                "valid": False,
                "checked_entries": len(ordered),
                "broken_at_seq": seq,
                "reason": f"entry_hash mismatch at seq {seq}: entry was altered.",
            }
        expected_prev = actual_hash

    return {
        "valid": True,
        "checked_entries": len(ordered),
        "broken_at_seq": None,
        "latest_hash": expected_prev,
        "reason": "All audit log entries form an unbroken SHA-256 hash chain.",
    }


# -----------------------------------------------------------------------------
# AES-256-GCM Encryption at Rest
# -----------------------------------------------------------------------------
def _load_aes_key(key_b64: str) -> bytes:
    try:
        key = base64.b64decode(key_b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError("AES_MASTER_KEY must be valid base64.") from exc
    if len(key) != 32:
        raise ValueError("AES_MASTER_KEY must decode to exactly 32 bytes (256 bits).")
    return key


def encrypt_aes_gcm(plaintext: bytes, key_b64: str, aad: bytes | None = None) -> tuple[bytes, str]:
    """Encrypt bytes using AES-256-GCM with a fresh random 96-bit nonce.

    Returns (ciphertext_with_tag_bytes, nonce_b64).
    """
    key = _load_aes_key(key_b64)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return ciphertext, base64.b64encode(nonce).decode("ascii")


def decrypt_aes_gcm(ciphertext: bytes, nonce_b64: str, key_b64: str, aad: bytes | None = None) -> bytes:
    """Decrypt AES-256-GCM bytes and authenticate the GCM tag and optional AAD."""
    key = _load_aes_key(key_b64)
    nonce = base64.b64decode(nonce_b64.encode("ascii"), validate=True)
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


# -----------------------------------------------------------------------------
# Ed25519 Digital Signatures
# -----------------------------------------------------------------------------
def sign_hash_ed25519(payload_hash_hex: str, private_key_b64: str) -> str:
    priv_bytes = base64.b64decode(private_key_b64.encode("ascii"), validate=True)
    private_key = Ed25519PrivateKey.from_private_bytes(priv_bytes)
    signature = private_key.sign(payload_hash_hex.encode("utf-8"))
    return base64.b64encode(signature).decode("ascii")


def verify_hash_ed25519(payload_hash_hex: str, signature_b64: str, public_key_b64: str) -> bool:
    try:
        pub_bytes = base64.b64decode(public_key_b64.encode("ascii"), validate=True)
        sig_bytes = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        public_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        public_key.verify(sig_bytes, payload_hash_hex.encode("utf-8"))
        return True
    except Exception:
        return False


# -----------------------------------------------------------------------------
# Access Link Tokens (Time-limited sharing)
# -----------------------------------------------------------------------------
def generate_access_token() -> tuple[str, str]:
    """Return (raw_token, sha256_token_hash). Only hash is stored in DB."""
    raw = secrets.token_urlsafe(32)
    return raw, sha256_hex(raw)


# -----------------------------------------------------------------------------
# Account Number Masking
# -----------------------------------------------------------------------------
def mask_account_number(raw: str | None) -> str:
    if not raw:
        return "XXXX-0000"
    digits = re.sub(r"\D", "", str(raw))
    if len(digits) < 4:
        return "XXXX-0000"
    return f"XXXX-{digits[-4:]}"


# -----------------------------------------------------------------------------
# JWT & RBAC Dependencies
# -----------------------------------------------------------------------------
def _require_jwt_secret(settings: Settings) -> str:
    secret = settings.jwt_secret or ""
    if len(secret) < 32 or secret.startswith("replace-with"):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="JWT_SECRET is missing or too short (minimum 32 characters required).",
        )
    return secret


def create_access_token(
    *,
    user_id: str,
    email: str,
    role: str,
    full_name: str,
    settings: Settings,
) -> tuple[str, datetime]:
    secret = _require_jwt_secret(settings)
    expires_at = datetime.now(timezone.utc) + timedelta(minutes=settings.jwt_expire_minutes)
    payload = {
        "sub": user_id,
        "email": email,
        "role": role,
        "name": full_name,
        "iat": int(datetime.now(timezone.utc).timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, secret, algorithm=settings.jwt_algorithm)
    return token, expires_at


def decode_access_token(token: str, settings: Settings) -> dict[str, Any]:
    secret = _require_jwt_secret(settings)
    try:
        return jwt.decode(token, secret, algorithms=[settings.jwt_algorithm])
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expired. Please sign in again.",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication token.",
        ) from exc


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    settings: Settings = Depends(get_settings),
) -> dict[str, Any]:
    if credentials is None or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required.",
        )
    claims = decode_access_token(credentials.credentials, settings)
    return {
        "id": claims["sub"],
        "email": claims["email"],
        "role": claims["role"],
        "full_name": claims.get("name", ""),
    }


def require_roles(*allowed_roles: str) -> Callable[..., dict[str, Any]]:
    def _checker(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        if user["role"] not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Access denied for role '{user['role']}'. "
                    f"Required role: {', '.join(allowed_roles)}."
                ),
            )
        return user

    return _checker
