from __future__ import annotations

import pytest
from cryptography.exceptions import InvalidTag

from backend.security import (
    build_audit_canonical_payload,
    compute_chain_entry_hash,
    decrypt_aes_gcm,
    encrypt_aes_gcm,
    generate_aes_key_b64,
    generate_ed25519_keypair_b64,
    hash_password,
    mask_account_number,
    sign_hash_ed25519,
    verify_audit_chain,
    verify_hash_ed25519,
    verify_password,
)


def test_bcrypt_round_trip() -> None:
    hashed = hash_password("StrongPass123!")
    assert verify_password("StrongPass123!", hashed) is True
    assert verify_password("WrongPass!", hashed) is False


def test_aes_256_gcm_encrypt_decrypt_and_tamper_detection() -> None:
    key = generate_aes_key_b64()
    plaintext = b"Sensitive bank statement PDF bytes"
    aad = b"owner-1:doc-1"

    ct, nonce = encrypt_aes_gcm(plaintext, key, aad=aad)
    assert ct != plaintext
    assert decrypt_aes_gcm(ct, nonce, key, aad=aad) == plaintext

    # Tampered ciphertext MUST fail GCM authentication tag verification
    tampered = bytearray(ct)
    tampered[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(bytes(tampered), nonce, key, aad=aad)

    # Wrong AAD MUST fail
    with pytest.raises(InvalidTag):
        decrypt_aes_gcm(ct, nonce, key, aad=b"other-owner:doc-1")


def test_ed25519_signature_and_tamper() -> None:
    priv, pub = generate_ed25519_keypair_b64()
    digest = "a" * 64
    sig = sign_hash_ed25519(digest, priv)
    assert verify_hash_ed25519(digest, sig, pub) is True
    assert verify_hash_ed25519("b" + "a" * 63, sig, pub) is False


def test_sha256_audit_hash_chain_detects_tampering() -> None:
    p1 = build_audit_canonical_payload(
        actor_id="u1", actor_role="owner", action="document.uploaded",
        resource_type="document", resource_id="d1", metadata={}, timestamp_iso="2026-12-01T00:00:00+00:00"
    )
    h1 = compute_chain_entry_hash("GENESIS", p1)
    p2 = build_audit_canonical_payload(
        actor_id="u2", actor_role="verifier", action="request.created",
        resource_type="verification_request", resource_id="r1", metadata={}, timestamp_iso="2026-12-01T00:01:00+00:00"
    )
    h2 = compute_chain_entry_hash(h1, p2)

    entries = [
        {"seq": 1, "prev_hash": "GENESIS", "canonical_payload": p1, "entry_hash": h1},
        {"seq": 2, "prev_hash": h1, "canonical_payload": p2, "entry_hash": h2},
    ]
    assert verify_audit_chain(entries)["valid"] is True

    # Tamper entry 1 payload
    entries[0]["canonical_payload"] = p1.replace("document.uploaded", "document.deleted")
    check = verify_audit_chain(entries)
    assert check["valid"] is False
    assert check["broken_at_seq"] == 1


def test_account_number_masking() -> None:
    assert mask_account_number("450188991234") == "XXXX-1234"
    assert mask_account_number("A/C: 9800-4455-5678") == "XXXX-5678"
    assert mask_account_number("") == "XXXX-0000"


def test_untrusted_issuer_key_rejected() -> None:
    from backend.security import canonical_json_bytes, sha256_hex
    from backend.services.signing import verify_signed_report

    real_priv, real_pub = generate_ed25519_keypair_b64()
    attacker_priv, attacker_pub = generate_ed25519_keypair_b64()
    payload = {"monthly_average": 999999.0, "status_label": "PASSED"}
    digest = sha256_hex(canonical_json_bytes(payload))
    forged_sig = sign_hash_ed25519(digest, attacker_priv)

    res = verify_signed_report(
        report_payload=payload,
        signature_ed25519=forged_sig,
        signing_public_key=attacker_pub,
        claimed_payload_sha256=digest,
        trusted_public_key=real_pub,
    )
    assert res["valid"] is False
    assert res["verdict"] == "UNTRUSTED_ISSUER_KEY"
    assert res["is_trusted_issuer_key"] is False


def test_filename_sanitization_prevents_header_injection() -> None:
    from backend.routers.documents import _sanitize_filename

    dirty = '..\\..\\evil";\r\nX-Injected: 1.pdf'
    cleaned = _sanitize_filename(dirty)
    assert ".." not in cleaned
    assert "/" not in cleaned
    assert "\\" not in cleaned
    assert '"' not in cleaned
    assert "\r" not in cleaned
    assert "\n" not in cleaned
    assert cleaned.endswith(".pdf")


def test_login_rate_limiter_blocks_brute_force(api_client) -> None:
    api_client.post(
        "/api/auth/register",
        json={"email": "victim@example.com", "full_name": "Victim", "password": "Password123!", "role": "owner"},
    )
    for _ in range(10):
        resp = api_client.post("/api/auth/login", json={"email": "victim@example.com", "password": "WrongPassword!"})
        assert resp.status_code == 401
    blocked = api_client.post("/api/auth/login", json={"email": "victim@example.com", "password": "WrongPassword!"})
    assert blocked.status_code == 429
