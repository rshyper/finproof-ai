from __future__ import annotations

import time
from collections import defaultdict, deque

from fastapi import APIRouter, Depends, HTTPException, Request, status

from backend.config import Settings, get_settings
from backend.db import SupabaseRepository, get_repo
from backend.schemas import LoginRequest, RegisterRequest, TokenResponse, UserPublic
from backend.security import (
    create_access_token,
    get_current_user,
    hash_password,
    verify_password,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])

# Sliding-window brute-force guard (max 10 failed login attempts per key per 5 minutes)
_FAILED_LOGINS: dict[str, deque[float]] = defaultdict(deque)
_MAX_FAILED_ATTEMPTS = 10
_LOCKOUT_WINDOW_SECONDS = 300.0


def _check_rate_limit(key: str) -> None:
    now = time.monotonic()
    q = _FAILED_LOGINS[key]
    while q and (now - q[0]) > _LOCKOUT_WINDOW_SECONDS:
        q.popleft()
    if len(q) >= _MAX_FAILED_ATTEMPTS:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Please wait 5 minutes and try again.",
        )


def _record_failed_login(key: str) -> None:
    _FAILED_LOGINS[key].append(time.monotonic())


def _clear_failed_logins(key: str) -> None:
    _FAILED_LOGINS.pop(key, None)


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
def register(
    body: RegisterRequest,
    repo: SupabaseRepository = Depends(get_repo),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    email = body.email.strip().lower()
    existing = repo.get_user_by_email(email)
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists.",
        )

    if body.role not in ("owner", "verifier"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin accounts cannot be created via public registration.",
        )

    user_row = repo.create_user(
        {
            "email": email,
            "full_name": body.full_name.strip(),
            "password_hash": hash_password(body.password),
            "role": body.role,
            "organization": body.organization.strip(),
            "is_active": True,
        }
    )

    repo.append_audit(
        actor_id=user_row["id"],
        actor_role=user_row["role"],
        action="user.registered",
        resource_type="user",
        resource_id=user_row["id"],
        metadata={"role": user_row["role"]},
    )

    token, expires_at = create_access_token(
        user_id=user_row["id"],
        email=user_row["email"],
        role=user_row["role"],
        full_name=user_row["full_name"],
        settings=settings,
    )
    return TokenResponse(
        access_token=token,
        expires_at=expires_at,
        user=UserPublic(
            id=user_row["id"],
            email=user_row["email"],
            full_name=user_row["full_name"],
            role=user_row["role"],
            organization=user_row.get("organization", ""),
            is_active=user_row.get("is_active", True),
            created_at=user_row.get("created_at"),
        ),
    )


@router.post("/login", response_model=TokenResponse)
def login(
    body: LoginRequest,
    request: Request,
    repo: SupabaseRepository = Depends(get_repo),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    email = body.email.strip().lower()
    rate_key = f"login:{request.client.host if request.client else 'unknown'}:{email}"
    _check_rate_limit(rate_key)
    user_row = repo.get_user_by_email(email)
    if not user_row or not verify_password(body.password, user_row["password_hash"]):
        _record_failed_login(rate_key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
        )
    if not user_row.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated.",
        )
    _clear_failed_logins(rate_key)

    repo.append_audit(
        actor_id=user_row["id"],
        actor_role=user_row["role"],
        action="user.login",
        resource_type="user",
        resource_id=user_row["id"],
        metadata={"email_domain": email.split("@")[-1] if "@" in email else ""},
    )

    token, expires_at = create_access_token(
        user_id=user_row["id"],
        email=user_row["email"],
        role=user_row["role"],
        full_name=user_row["full_name"],
        settings=settings,
    )
    return TokenResponse(
        access_token=token,
        expires_at=expires_at,
        user=UserPublic(
            id=user_row["id"],
            email=user_row["email"],
            full_name=user_row["full_name"],
            role=user_row["role"],
            organization=user_row.get("organization", ""),
            is_active=user_row.get("is_active", True),
            created_at=user_row.get("created_at"),
        ),
    )


@router.post("/admin-login", response_model=TokenResponse)
def admin_login(
    body: LoginRequest,
    request: Request,
    repo: SupabaseRepository = Depends(get_repo),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    email = body.email.strip().lower()
    rate_key = f"admin:{request.client.host if request.client else 'unknown'}:{email}"
    _check_rate_limit(rate_key)
    user_row = repo.get_user_by_email(email)
    if not user_row or not verify_password(body.password, user_row["password_hash"]):
        _record_failed_login(rate_key)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid admin email or password.",
        )
    if user_row["role"] != "admin":
        _record_failed_login(rate_key)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This login portal is restricted to pre-provisioned Admin accounts.",
        )
    if not user_row.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated.",
        )
    _clear_failed_logins(rate_key)

    repo.append_audit(
        actor_id=user_row["id"],
        actor_role="admin",
        action="admin.login",
        resource_type="user",
        resource_id=user_row["id"],
        metadata={"portal": "admin-login"},
    )

    token, expires_at = create_access_token(
        user_id=user_row["id"],
        email=user_row["email"],
        role="admin",
        full_name=user_row["full_name"],
        settings=settings,
    )
    return TokenResponse(
        access_token=token,
        expires_at=expires_at,
        user=UserPublic(
            id=user_row["id"],
            email=user_row["email"],
            full_name=user_row["full_name"],
            role="admin",
            organization=user_row.get("organization", ""),
            is_active=user_row.get("is_active", True),
            created_at=user_row.get("created_at"),
        ),
    )


@router.get("/me", response_model=UserPublic)
def get_me(
    current_user: dict = Depends(get_current_user),
    repo: SupabaseRepository = Depends(get_repo),
) -> UserPublic:
    user_row = repo.get_user_by_id(current_user["id"])
    if not user_row:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found.")
    return UserPublic(
        id=user_row["id"],
        email=user_row["email"],
        full_name=user_row["full_name"],
        role=user_row["role"],
        organization=user_row.get("organization", ""),
        is_active=user_row.get("is_active", True),
        created_at=user_row.get("created_at"),
    )


@router.get("/public-key")
def get_signing_public_key(settings: Settings = Depends(get_settings)) -> dict:
    return {
        "algorithm": "Ed25519",
        "hash_algorithm": "SHA-256",
        "issuer": settings.app_name,
        "public_key_b64": settings.ed25519_public_key,
    }
