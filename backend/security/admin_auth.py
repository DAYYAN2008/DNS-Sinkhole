"""Administrator authentication, CSRF verification, and audit logging (Phase 6A)."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import json
import logging
import secrets
from typing import Any, Literal
from urllib.parse import urlparse

from fastapi import Request

from backend.api.errors import APIError

ADMIN_SESSION_COOKIE = "sinkmesh_admin_session"
_TRUSTED_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "testclient"})
_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SENSITIVE_DETAIL_KEYS = frozenset({"token", "token_hash", "local_admin_token", "password", "secret"})

audit_logger = logging.getLogger("sinkmesh.admin_audit")


@dataclass(frozen=True, slots=True)
class AdminIdentity:
    identity: str
    auth_method: Literal["tailscale", "token", "cookie"]


def _sign_session_payload(secret_key: str, payload: str) -> str:
    return hmac.new(secret_key.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).hexdigest()


def create_session_cookie_value(local_admin_token: str) -> tuple[str, str]:
    """Return ``(signed_cookie_value, csrf_token)`` bound to ``local_admin_token``."""
    nonce = secrets.token_urlsafe(16)
    csrf_token = secrets.token_urlsafe(24)
    payload = f"{nonce}.{csrf_token}"
    sig = _sign_session_payload(local_admin_token, payload)
    return f"{payload}.{sig}", csrf_token


def verify_session_cookie_value(cookie_value: str, local_admin_token: str) -> str | None:
    """Validate signed session cookie and return its embedded CSRF token, or ``None``."""
    parts = cookie_value.split(".")
    if len(parts) != 3:
        return None
    nonce, csrf_token, presented_sig = parts
    if not nonce or not csrf_token or not presented_sig:
        return None
    expected_sig = _sign_session_payload(local_admin_token, f"{nonce}.{csrf_token}")
    if not hmac.compare_digest(presented_sig, expected_sig):
        return None
    return csrf_token


def _expected_origin(request: Request) -> str:
    settings = request.app.state.settings
    public_base = (settings.PUBLIC_BASE_URL or "").strip()
    if public_base:
        parsed = urlparse(public_base)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme).split(",")[0].strip().lower()
    host = (
        request.headers.get("x-forwarded-host")
        or request.headers.get("host")
        or request.url.netloc
    ).split(",")[0].strip().lower()
    return f"{proto}://{host}"


def _is_same_origin(header_value: str, expected_origin: str) -> bool:
    parsed = urlparse(header_value.strip())
    if not parsed.scheme or not parsed.netloc:
        return False
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}" == expected_origin


def _verify_csrf(request: Request, expected_csrf: str) -> bool:
    presented_csrf = request.headers.get("x-csrf-token")
    if presented_csrf is not None:
        return hmac.compare_digest(presented_csrf.strip(), expected_csrf)

    allowed_origins = {_expected_origin(request)}
    peer = request.client.host if request.client else ""
    if peer in ("127.0.0.1", "::1") and not request.headers.get("x-forwarded-host"):
        local_host = (request.headers.get("host") or request.url.netloc).split(",")[0].strip().lower()
        if local_host:
            allowed_origins.add(f"{request.url.scheme.lower()}://{local_host}")

    origin = request.headers.get("origin")
    if origin:
        return any(_is_same_origin(origin, exp) for exp in allowed_origins)
    referer = request.headers.get("referer")
    if referer:
        return any(_is_same_origin(referer, exp) for exp in allowed_origins)
    return False


def _extract_bearer_or_header_token(request: Request) -> str | None:
    auth_header = request.headers.get("authorization")
    if auth_header:
        scheme, _, value = auth_header.partition(" ")
        if scheme.lower() == "bearer" and value.strip():
            return value.strip()
    admin_header = request.headers.get("x-admin-token")
    if admin_header and admin_header.strip():
        return admin_header.strip()
    return None


async def require_admin(request: Request) -> AdminIdentity:
    """FastAPI dependency enforcing administrator authentication on ``/api/v1/*``."""
    settings = request.app.state.settings
    client_host = request.client.host if request.client is not None else None

    # 1. Primary: Tailscale Serve identity header (trusted only from loopback).
    ts_login = request.headers.get("tailscale-user-login")
    if ts_login and client_host in _TRUSTED_LOOPBACK_HOSTS:
        normalized = ts_login.strip().lower()
        allowlist = {user.strip().lower() for user in settings.admin_users}
        if normalized in allowlist:
            return AdminIdentity(identity=normalized, auth_method="tailscale")
        raise APIError(403, "FORBIDDEN", "User is not an authorized administrator")

    # 2. Fallback: local/hotspot token (header or signed HttpOnly cookie).
    local_token = (settings.LOCAL_ADMIN_TOKEN or "").strip()
    if local_token:
        presented_token = _extract_bearer_or_header_token(request)
        if presented_token is not None and hmac.compare_digest(presented_token, local_token):
            return AdminIdentity(identity="local-admin", auth_method="token")

        session_cookie = request.cookies.get(ADMIN_SESSION_COOKIE)
        if session_cookie:
            csrf_token = verify_session_cookie_value(session_cookie, local_token)
            if csrf_token is not None:
                if request.method.upper() in _MUTATING_METHODS and not _verify_csrf(request, csrf_token):
                    raise APIError(403, "CSRF_FAILED", "Missing or invalid CSRF token")
                return AdminIdentity(identity="local-admin", auth_method="cookie")

    raise APIError(401, "UNAUTHORIZED", "Administrator authentication required")


def _sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if not details:
        return {}
    sanitized: dict[str, Any] = {}
    for key, value in details.items():
        lower_key = key.lower()
        if lower_key in _SENSITIVE_DETAIL_KEYS or "token" in lower_key or "secret" in lower_key:
            continue
        sanitized[key] = value
    return sanitized


def log_admin_action(
    admin_identity: str,
    action: str,
    target: str,
    details: dict[str, Any] | None = None,
) -> None:
    """Emit a structured audit log entry without ever recording tokens or hashes."""
    safe_details = _sanitize_details(details)
    audit_logger.info(
        "admin_audit actor=%s action=%s target=%s details=%s",
        admin_identity,
        action,
        target,
        json.dumps(safe_details, sort_keys=True, default=str),
    )
