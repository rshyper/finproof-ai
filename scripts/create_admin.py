"""Secure CLI tool to provision a FinProof AI Admin account (never exposed via public signup).

Usage:
    python scripts/create_admin.py
    python scripts/create_admin.py --email admin@finproof.local --name "System Admin"
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.db import get_repo  # noqa: E402
from backend.security import hash_password  # noqa: E402


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a FinProof AI Admin account in Supabase.")
    parser.add_argument("--email", help="Admin email address")
    parser.add_argument("--name", help="Admin full name")
    parser.add_argument("--org", default="FinProof Security", help="Organization name (optional)")
    parser.add_argument("--password", help="Admin password (if omitted, prompted securely)")
    args = parser.parse_args()

    email = (args.email or input("Admin email: ")).strip().lower()
    full_name = (args.name or input("Admin full name: ")).strip()
    password = args.password or getpass.getpass("Admin password (min 8 chars): ")

    if not email or "@" not in email:
        print("Error: Valid email address is required.")
        sys.exit(1)
    if len(full_name) < 2:
        print("Error: Full name must be at least 2 characters.")
        sys.exit(1)
    if len(password) < 8:
        print("Error: Password must be at least 8 characters.")
        sys.exit(1)

    repo = get_repo()
    existing = repo.get_user_by_email(email)
    if existing:
        print(f"Error: An account with email '{email}' already exists (role: {existing['role']}).")
        sys.exit(1)

    admin_row = repo.create_user(
        {
            "email": email,
            "full_name": full_name,
            "password_hash": hash_password(password),
            "role": "admin",
            "organization": args.org.strip(),
            "is_active": True,
        }
    )
    repo.append_audit(
        actor_id=admin_row["id"],
        actor_role="cli_provisioner",
        action="admin.provisioned",
        resource_type="user",
        resource_id=admin_row["id"],
        metadata={"method": "scripts/create_admin.py"},
    )
    print(f"Admin account created successfully: {admin_row['email']} (id: {admin_row['id']})")
    print("Sign in via the 'Admin Login' tab in Streamlit.")


if __name__ == "__main__":
    main()
