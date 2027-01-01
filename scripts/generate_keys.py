"""Generate cryptographic keys for FinProof AI (.env)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.security import (  # noqa: E402
    generate_aes_key_b64,
    generate_ed25519_keypair_b64,
    generate_jwt_secret,
)


def main() -> None:
    jwt_secret = generate_jwt_secret()
    aes_key = generate_aes_key_b64()
    ed_priv, ed_pub = generate_ed25519_keypair_b64()

    print("# Paste these generated values into your .env file (DO NOT commit them to Git):")
    print(f"JWT_SECRET={jwt_secret}")
    print(f"AES_MASTER_KEY={aes_key}")
    print(f"ED25519_PRIVATE_KEY={ed_priv}")
    print(f"ED25519_PUBLIC_KEY={ed_pub}")


if __name__ == "__main__":
    main()
