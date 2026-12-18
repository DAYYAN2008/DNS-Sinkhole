"""Generate a strong ``LOCAL_ADMIN_TOKEN`` for local/hotspot SINKMESH administration.

Usage:
    python scripts/create_admin.py
"""

from __future__ import annotations

import secrets


def main() -> None:
    token = secrets.token_urlsafe(32)
    print("Generated SINKMESH local administrator token:")
    print()
    print(f"    LOCAL_ADMIN_TOKEN={token}")
    print()
    print("Add the line above to your local .env file (never commit .env to git).")
    print("Then restart SINKMESH and authenticate via:")
    print("  - Header: Authorization: Bearer <token>  (or X-Admin-Token: <token>)")
    print("  - Or POST /api/v1/auth/login with {\"token\": \"<token>\"}")


if __name__ == "__main__":
    main()
