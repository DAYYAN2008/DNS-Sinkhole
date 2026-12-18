"""Administrator authentication endpoints (``/api/v1/auth/*``)."""

from __future__ import annotations

import hmac

from fastapi import APIRouter, Depends, Request, Response
from pydantic import BaseModel

from backend.api.errors import APIError
from backend.security.admin_auth import (
    ADMIN_SESSION_COOKIE,
    AdminIdentity,
    create_session_cookie_value,
    log_admin_action,
    require_admin,
)

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


class LoginRequest(BaseModel):
    token: str


@router.get("/me")
async def auth_me(admin: AdminIdentity = Depends(require_admin)) -> dict[str, str]:
    return {"identity": admin.identity, "auth_method": admin.auth_method}


@router.post("/login")
async def auth_login(body: LoginRequest, request: Request, response: Response) -> dict[str, str]:
    settings = request.app.state.settings
    local_token = (settings.LOCAL_ADMIN_TOKEN or "").strip()
    if not local_token or not hmac.compare_digest(body.token.strip(), local_token):
        raise APIError(401, "INVALID_CREDENTIALS", "Invalid administrator token")

    cookie_value, csrf_token = create_session_cookie_value(local_token)
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme).split(",")[0].strip().lower()
    response.set_cookie(
        key=ADMIN_SESSION_COOKIE,
        value=cookie_value,
        httponly=True,
        samesite="strict",
        secure=(proto == "https"),
        path="/api/v1",
    )
    log_admin_action("local-admin", "auth.login", "session", {"auth_method": "cookie"})
    return {
        "identity": "local-admin",
        "auth_method": "cookie",
        "csrf_token": csrf_token,
    }


@router.post("/logout")
async def auth_logout(
    response: Response,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, str]:
    response.delete_cookie(
        key=ADMIN_SESSION_COOKIE,
        path="/api/v1",
        httponly=True,
        samesite="strict",
    )
    log_admin_action(admin.identity, "auth.logout", "session", {"auth_method": admin.auth_method})
    return {"status": "logged_out"}
