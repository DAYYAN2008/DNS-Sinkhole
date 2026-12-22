"""Policy versioning, scoped exceptions, and shadow mode API (``/api/v1/policies/*``)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import delete, select

from backend.api.errors import APIError
from backend.database.models import Client, PolicyRule, PolicyVersion, SystemSetting, utc_now
from backend.dns_engine.parser import normalize_domain
from backend.security.admin_auth import AdminIdentity, log_admin_action, require_admin
from backend.security.policy_engine import (
    PolicyRuleSpec,
    PolicyVersionNotFoundError,
    activate_policy_version,
    create_policy_version,
    load_version_from_db,
)
from backend.simulation.replay import get_shadow_impact_summary

router = APIRouter(
    prefix="/api/v1/policies",
    tags=["policies"],
    dependencies=[Depends(require_admin)],
)

_MAX_RULE_EXPIRY_DAYS = 365
_EXCEPTION_PRIORITY = 1000


class PolicyRuleInput(BaseModel):
    domain: str
    match_type: str = "suffix"
    action: str = "block"
    category: str = "custom"
    client_id: str | None = None
    priority: int = 0
    expires_at: datetime | None = None
    reason: str | None = None
    enabled: bool = True


class CreatePolicyVersionRequest(BaseModel):
    description: str = ""
    rules: list[PolicyRuleInput] = Field(default_factory=list)


class CreateExceptionRequest(BaseModel):
    client_id: str | None = None
    domain: str
    expires_in_minutes: int
    reason: str


class ShadowStartRequest(BaseModel):
    candidate_policy_version: int


class UpdatePolicyRuleRequest(BaseModel):
    action: str | None = None
    enabled: bool | None = None


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _serialize_rule(rule: PolicyRule) -> dict[str, Any]:
    return {
        "id": rule.id,
        "domain": rule.domain,
        "match_type": rule.match_type,
        "action": rule.action,
        "category": rule.category,
        "client_id": rule.client_id,
        "priority": rule.priority,
        "expires_at": rule.expires_at,
        "reason": rule.reason,
        "enabled": rule.enabled,
    }


def _serialize_version(
    version: PolicyVersion,
    rules: list[PolicyRule],
    *,
    shadow_version_id: int | None,
) -> dict[str, Any]:
    return {
        "id": version.id,
        "version_number": version.version_number,
        "description": version.description,
        "created_at": version.created_at,
        "created_by": version.created_by,
        "is_active": version.is_active,
        "is_shadow": shadow_version_id is not None and version.id == shadow_version_id,
        "rules": [_serialize_rule(r) for r in rules],
    }


async def _upsert_system_setting(session: Any, key: str, value: str) -> None:
    existing = await session.get(SystemSetting, key)
    if existing is None:
        session.add(SystemSetting(key=key, value=value, updated_at=utc_now()))
    else:
        existing.value = value
        existing.updated_at = utc_now()
    await session.commit()


@router.get("/versions")
async def list_policy_versions(request: Request) -> dict[str, Any]:
    shadow_snap = request.app.state.policy_engine.shadow_snapshot
    shadow_vid = shadow_snap.version_id if shadow_snap is not None else None

    async with request.app.state.sessionmaker() as session:
        versions = (
            await session.execute(
                select(PolicyVersion).order_by(PolicyVersion.version_number.desc())
            )
        ).scalars().all()
        all_rules = (
            await session.execute(select(PolicyRule).order_by(PolicyRule.id.asc()))
        ).scalars().all()

    rules_by_version: dict[int, list[PolicyRule]] = {}
    for rule in all_rules:
        rules_by_version.setdefault(rule.version_id, []).append(rule)

    return {
        "items": [
            _serialize_version(v, rules_by_version.get(v.id, []), shadow_version_id=shadow_vid)
            for v in versions
        ]
    }


@router.post("/versions", status_code=status.HTTP_201_CREATED)
async def create_version(
    body: CreatePolicyVersionRequest,
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    now = utc_now()
    max_expiry = now + timedelta(days=_MAX_RULE_EXPIRY_DAYS)
    specs: list[PolicyRuleSpec] = []
    referenced_clients: set[str] = set()

    for idx, rule in enumerate(body.rules):
        exp_utc: datetime | None = None
        if rule.expires_at is not None:
            exp_utc = _ensure_utc(rule.expires_at)
            if exp_utc <= now:
                raise APIError(400, "INVALID_EXPIRY", f"Rule {idx} expires_at must be in the future")
            if exp_utc > max_expiry:
                raise APIError(
                    400,
                    "INVALID_EXPIRY",
                    f"Rule {idx} expires_at cannot exceed {_MAX_RULE_EXPIRY_DAYS} days",
                )
        if rule.client_id is not None:
            referenced_clients.add(rule.client_id)

        specs.append(
            PolicyRuleSpec(
                domain=rule.domain,
                match_type=rule.match_type,
                action=rule.action,
                category=rule.category,
                client_id=rule.client_id,
                priority=rule.priority,
                expires_at=exp_utc,
                reason=rule.reason,
                enabled=rule.enabled,
            )
        )

    async with request.app.state.sessionmaker() as session:
        if referenced_clients:
            existing_ids = set(
                (
                    await session.execute(
                        select(Client.id).where(Client.id.in_(referenced_clients))
                    )
                ).scalars().all()
            )
            missing = referenced_clients - existing_ids
            if missing:
                raise APIError(
                    400,
                    "INVALID_CLIENT",
                    f"Referenced client(s) do not exist: {', '.join(sorted(missing))}",
                )

        try:
            version = await create_policy_version(
                session,
                description=body.description.strip(),
                rules=specs,
                created_by=admin.identity,
            )
        except ValueError as exc:
            raise APIError(400, "INVALID_RULE", str(exc)) from None

        created_rules = (
            await session.execute(
                select(PolicyRule).where(PolicyRule.version_id == version.id).order_by(PolicyRule.id.asc())
            )
        ).scalars().all()

    log_admin_action(
        admin.identity,
        "policy.create_version",
        str(version.id),
        {"version_number": version.version_number, "rule_count": len(created_rules)},
    )
    shadow_snap = request.app.state.policy_engine.shadow_snapshot
    shadow_vid = shadow_snap.version_id if shadow_snap is not None else None
    return _serialize_version(version, list(created_rules), shadow_version_id=shadow_vid)


@router.patch("/rules/{rule_id}")
async def update_active_rule(
    rule_id: str,
    body: UpdatePolicyRuleRequest,
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    async with request.app.state.sessionmaker() as session:
        rule = await session.get(PolicyRule, rule_id)
        if rule is None:
            raise APIError(404, "RULE_NOT_FOUND", f"Rule {rule_id} not found")
        version = await session.get(PolicyVersion, rule.version_id)
        if version is None or not version.is_active:
            raise APIError(409, "POLICY_VERSION_NOT_ACTIVE", "Only rules on the active policy version can be modified in-place")

        changes: dict[str, Any] = {}
        if body.action is not None:
            act = body.action.strip().lower()
            if act not in ("block", "allow"):
                raise APIError(400, "INVALID_RULE", "action must be 'block' or 'allow'")
            rule.action = act
            changes["action"] = act
        if body.enabled is not None:
            rule.enabled = body.enabled
            changes["enabled"] = body.enabled

        await session.commit()
        await session.refresh(rule)
        await request.app.state.policy_engine.load_active_from_db(session)

    log_admin_action(admin.identity, "policy.update_rule", rule_id, changes)
    return _serialize_rule(rule)


@router.delete("/rules/{rule_id}")
async def delete_active_rule(
    rule_id: str,
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    async with request.app.state.sessionmaker() as session:
        rule = await session.get(PolicyRule, rule_id)
        if rule is None:
            raise APIError(404, "RULE_NOT_FOUND", f"Rule {rule_id} not found")
        version = await session.get(PolicyVersion, rule.version_id)
        if version is None or not version.is_active:
            raise APIError(409, "POLICY_VERSION_NOT_ACTIVE", "Only rules on the active policy version can be deleted in-place")

        await session.execute(delete(PolicyRule).where(PolicyRule.id == rule_id))
        await session.commit()
        await request.app.state.policy_engine.load_active_from_db(session)

    log_admin_action(admin.identity, "policy.delete_rule", rule_id, {"version_id": version.id})
    return {"deleted": True, "id": rule_id}


@router.post("/versions/{version_id}/activate")
async def activate_version(
    version_id: int,
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    async with request.app.state.sessionmaker() as session:
        try:
            snapshot = await activate_policy_version(
                session,
                version_id,
                policy_engine=request.app.state.policy_engine,
            )
        except PolicyVersionNotFoundError as exc:
            raise APIError(404, "POLICY_VERSION_NOT_FOUND", str(exc)) from None

        await _upsert_system_setting(session, "active_policy_version_id", str(snapshot.version_id))

    log_admin_action(
        admin.identity,
        "policy.activate",
        str(version_id),
        {"version_number": snapshot.version_number, "rule_count": len(snapshot.rules)},
    )
    return {
        "id": snapshot.version_id,
        "version_number": snapshot.version_number,
        "is_active": True,
        "rule_count": len(snapshot.rules),
    }


@router.post("/exceptions", status_code=status.HTTP_201_CREATED)
async def create_scoped_exception(
    body: CreateExceptionRequest,
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    if not body.client_id or not body.client_id.strip():
        raise APIError(400, "CLIENT_REQUIRED", "Scoped exception requires a specific active client_id")
    if not (1 <= body.expires_in_minutes <= 1440):
        raise APIError(400, "INVALID_EXPIRY", "expires_in_minutes must be between 1 and 1440")
    reason = body.reason.strip()
    if not reason:
        raise APIError(400, "INVALID_REASON", "Exception reason must be non-empty")

    try:
        normalized_domain = normalize_domain(body.domain).to_text()
    except Exception as exc:  # noqa: BLE001
        raise APIError(400, "INVALID_DOMAIN", f"Invalid domain: {exc}") from None
    if normalized_domain == ".":
        raise APIError(400, "INVALID_DOMAIN", "Exception domain cannot be the DNS root")

    client_id = body.client_id.strip()
    expires_at = utc_now() + timedelta(minutes=body.expires_in_minutes)

    async with request.app.state.sessionmaker() as session:
        client = (
            await session.execute(select(Client).where(Client.id == client_id))
        ).scalar_one_or_none()
        if client is None or client.status != "active":
            raise APIError(400, "INVALID_CLIENT", "Exception target client must exist and be active")

        active_version = (
            await session.execute(
                select(PolicyVersion)
                .where(PolicyVersion.is_active.is_(True))
                .order_by(PolicyVersion.version_number.desc())
                .limit(1)
            )
        ).scalar_one_or_none()

        cloned_specs: list[PolicyRuleSpec] = []
        if active_version is not None:
            existing_rules = (
                await session.execute(
                    select(PolicyRule)
                    .where(PolicyRule.version_id == active_version.id)
                    .order_by(PolicyRule.id.asc())
                )
            ).scalars().all()
            for r in existing_rules:
                cloned_specs.append(
                    PolicyRuleSpec(
                        domain=r.domain,
                        match_type=r.match_type,
                        action=r.action,
                        category=r.category,
                        client_id=r.client_id,
                        priority=r.priority,
                        expires_at=r.expires_at,
                        reason=r.reason,
                        enabled=r.enabled,
                    )
                )

        cloned_specs.append(
            PolicyRuleSpec(
                domain=normalized_domain,
                match_type="exact",
                action="allow",
                category="exception",
                client_id=client.id,
                priority=_EXCEPTION_PRIORITY,
                expires_at=expires_at,
                reason=reason,
                enabled=True,
            )
        )

        version = await create_policy_version(
            session,
            description=f"Temporary exception for {client.name} on {normalized_domain}: {reason}",
            rules=cloned_specs,
            created_by=admin.identity,
        )
        snapshot = await activate_policy_version(
            session,
            version.id,
            policy_engine=request.app.state.policy_engine,
        )
        await _upsert_system_setting(session, "active_policy_version_id", str(snapshot.version_id))

        created_rules = (
            await session.execute(
                select(PolicyRule).where(PolicyRule.version_id == version.id).order_by(PolicyRule.id.asc())
            )
        ).scalars().all()

    exception_rule = next(
        (
            r
            for r in reversed(created_rules)
            if r.client_id == client.id and r.category == "exception" and r.domain == normalized_domain
        ),
        created_rules[-1],
    )
    log_admin_action(
        admin.identity,
        "policy.create_exception",
        str(version.id),
        {
            "client_id": client.id,
            "domain": normalized_domain,
            "expires_in_minutes": body.expires_in_minutes,
        },
    )
    return {
        "version_id": snapshot.version_id,
        "version_number": snapshot.version_number,
        "is_active": True,
        "exception_rule": _serialize_rule(exception_rule),
    }


@router.post("/shadow/start")
async def start_shadow(
    body: ShadowStartRequest,
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    async with request.app.state.sessionmaker() as session:
        try:
            snapshot = await load_version_from_db(session, body.candidate_policy_version)
        except PolicyVersionNotFoundError as exc:
            raise APIError(404, "POLICY_VERSION_NOT_FOUND", str(exc)) from None

    request.app.state.policy_engine.set_shadow_snapshot(snapshot)
    log_admin_action(
        admin.identity,
        "policy.shadow_start",
        str(snapshot.version_id),
        {"version_number": snapshot.version_number},
    )
    return {
        "status": "active",
        "shadow_policy_version_id": snapshot.version_id,
        "version_number": snapshot.version_number,
    }


@router.post("/shadow/stop")
async def stop_shadow(
    request: Request,
    admin: AdminIdentity = Depends(require_admin),
) -> dict[str, Any]:
    request.app.state.policy_engine.clear_shadow_snapshot()
    log_admin_action(admin.identity, "policy.shadow_stop", "shadow", {})
    return {"status": "stopped", "shadow_policy_version_id": None}


@router.get("/shadow/summary")
async def shadow_summary(
    request: Request,
    version_id: int | None = None,
    since: datetime | None = None,
) -> dict[str, Any]:
    async with request.app.state.sessionmaker() as session:
        summary = await get_shadow_impact_summary(
            session,
            shadow_policy_version_id=version_id,
            since=_ensure_utc(since) if since is not None else None,
        )

    return {
        **summary,
        "client_impacts": [ci.to_dict() for ci in summary["client_impacts"]],
        "top_changed_domains": [dom.to_dict() for dom in summary["top_changed_domains"]],
    }
