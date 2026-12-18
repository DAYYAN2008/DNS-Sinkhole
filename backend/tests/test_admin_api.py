"""Phase 6A offline tests: admin auth, management REST API, and audit logging."""

from __future__ import annotations

from datetime import timedelta
import json
import logging

import dns.message
import dns.rdataclass
import dns.rdatatype
import dns.rrset
import httpx
import pytest
import pytest_asyncio
from sqlalchemy import func, select

from backend.config import get_settings
from backend.database.models import AnomalyAlert, QueryEvent, SystemSetting, utc_now
from backend.dns_engine.upstream import DOH_MEDIA_TYPE
from backend.main import create_app


class _FakeUpstream:
    """Offline deterministic upstream DoH stand-in."""

    def __init__(self) -> None:
        self.calls = 0

    async def forward(self, query_wire: bytes) -> tuple[dns.message.Message, bytes, float]:
        self.calls += 1
        req = dns.message.from_wire(query_wire)
        resp = dns.message.make_response(req)
        q = req.question[0]
        rrset = dns.rrset.from_text(q.name, 120, dns.rdataclass.IN, dns.rdatatype.A, "93.184.216.34")
        resp.answer.append(rrset)
        return resp, resp.to_wire(), 8.5

    async def check_health(self) -> tuple[bool, float, None]:
        return True, 1.2, None

    async def close(self) -> None:
        return None


def _make_dns_query(domain: str) -> bytes:
    return dns.message.make_query(domain, dns.rdatatype.A).to_wire()


@pytest_asyncio.fixture
async def api_env(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///:memory:")
    monkeypatch.setenv("ADMIN_TAILSCALE_USERS", "Admin@Example.com,ops@example.com")
    monkeypatch.setenv("LOCAL_ADMIN_TOKEN", "super-secret-local-admin-token")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://sinkmesh.example.ts.net")
    get_settings.cache_clear()

    app = create_app()
    async with app.router.lifespan_context(app):
        fake_upstream = _FakeUpstream()
        await app.state.upstream.close()
        app.state.upstream = fake_upstream
        app.state.resolver.upstream = fake_upstream
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            yield app, client, fake_upstream

    get_settings.cache_clear()


ADMIN_HEADERS = {"Tailscale-User-Login": "admin@example.com"}


# ---------------------------------------------------------------------------
# 1. Admin Auth & Public Health
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_health_remains_public(api_env):
    _, client, _ = api_env
    resp = await client.get("/api/v1/health")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_unauthenticated_rejected_401_with_error_envelope(api_env):
    _, client, _ = api_env
    for path in ("/api/v1/auth/me", "/api/v1/clients", "/api/v1/summary", "/api/v1/settings"):
        resp = await client.get(path)
        assert resp.status_code == 401
        body = resp.json()
        assert body["error"]["code"] == "UNAUTHORIZED"


@pytest.mark.asyncio
async def test_tailscale_header_allowed_for_allowlisted_user_case_insensitive(api_env):
    _, client, _ = api_env
    resp = await client.get("/api/v1/auth/me", headers={"Tailscale-User-Login": "ADMIN@EXAMPLE.COM"})
    assert resp.status_code == 200
    assert resp.json() == {"identity": "admin@example.com", "auth_method": "tailscale"}


@pytest.mark.asyncio
async def test_tailscale_header_rejected_for_non_allowlisted_user(api_env):
    _, client, _ = api_env
    resp = await client.get("/api/v1/auth/me", headers={"Tailscale-User-Login": "intruder@example.com"})
    assert resp.status_code == 403
    assert resp.json()["error"]["code"] == "FORBIDDEN"


@pytest.mark.asyncio
async def test_tailscale_header_ignored_from_non_loopback_client(api_env):
    app, _, _ = api_env
    transport = httpx.ASGITransport(app=app, client=("192.0.2.55", 54321))
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as remote_client:
        resp = await remote_client.get(
            "/api/v1/auth/me",
            headers={"Tailscale-User-Login": "admin@example.com"},
        )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_local_token_bearer_and_x_admin_token_allowed(api_env):
    _, client, _ = api_env
    r1 = await client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer super-secret-local-admin-token"},
    )
    assert r1.status_code == 200
    assert r1.json() == {"identity": "local-admin", "auth_method": "token"}

    r2 = await client.get(
        "/api/v1/auth/me",
        headers={"X-Admin-Token": "super-secret-local-admin-token"},
    )
    assert r2.status_code == 200
    assert r2.json() == {"identity": "local-admin", "auth_method": "token"}


@pytest.mark.asyncio
async def test_login_invalid_token_rejected_401(api_env):
    _, client, _ = api_env
    resp = await client.post("/api/v1/auth/login", json={"token": "wrong-token"})
    assert resp.status_code == 401
    assert resp.json()["error"]["code"] == "INVALID_CREDENTIALS"


@pytest.mark.asyncio
async def test_login_cookie_get_csrf_and_logout(api_env):
    _, client, _ = api_env
    login = await client.post("/api/v1/auth/login", json={"token": "super-secret-local-admin-token"})
    assert login.status_code == 200
    set_cookie = login.headers.get("set-cookie", "").lower()
    assert "httponly" in set_cookie
    assert "samesite=strict" in set_cookie
    csrf = login.json()["csrf_token"]

    me = await client.get("/api/v1/auth/me")
    assert me.status_code == 200
    assert me.json() == {"identity": "local-admin", "auth_method": "cookie"}

    # Mutating request without CSRF token or Origin is rejected.
    no_csrf = await client.post("/api/v1/clients", json={"name": "BlockedByCsrf"})
    assert no_csrf.status_code == 403
    assert no_csrf.json()["error"]["code"] == "CSRF_FAILED"

    # Mutating request with matching X-CSRF-Token succeeds.
    with_csrf = await client.post(
        "/api/v1/clients",
        json={"name": "AllowedByCsrf"},
        headers={"X-CSRF-Token": csrf},
    )
    assert with_csrf.status_code == 201

    # Logout with same-origin Origin succeeds and clears session cookie.
    logout = await client.post(
        "/api/v1/auth/logout",
        headers={"Origin": "https://sinkmesh.example.ts.net"},
    )
    assert logout.status_code == 200
    after_logout = await client.get("/api/v1/auth/me")
    assert after_logout.status_code == 401


# ---------------------------------------------------------------------------
# 2. Client Management API
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_enroll_client_returns_onetime_token_and_doh_urls(api_env, caplog: pytest.LogCaptureFixture):
    _, client, _ = api_env
    with caplog.at_level(logging.INFO, logger="sinkmesh.admin_audit"):
        resp = await client.post(
            "/api/v1/clients",
            json={"name": "Alice Laptop", "profile": "strict"},
            headers=ADMIN_HEADERS,
        )
    assert resp.status_code == 201
    data = resp.json()
    assert data["name"] == "Alice Laptop"
    assert data["profile"] == "strict"
    assert data["token"]
    assert data["doh_url"] == f"https://sinkmesh.example.ts.net/doh/{data['token']}/dns-query"
    assert data["doh_url_get"] == f"{data['doh_url']}{{?dns}}"
    assert "token_hash" not in data
    # Audit log must never contain the client token.
    assert any("client.create" in rec.getMessage() for rec in caplog.records)
    assert all(data["token"] not in rec.getMessage() for rec in caplog.records)


@pytest.mark.asyncio
async def test_list_clients_never_exposes_token_or_hash_and_aggregates_counts(api_env):
    app, client, _ = api_env
    created = (
        await client.post("/api/v1/clients", json={"name": "Phone"}, headers=ADMIN_HEADERS)
    ).json()
    cid = created["id"]

    async with app.state.sessionmaker() as session:
        session.add_all(
            [
                QueryEvent(
                    client_id=cid, qname="example.com.", qtype="A", qclass="IN",
                    rcode="NOERROR", decision="ALLOW", reason_code="DEFAULT_ALLOW",
                ),
                QueryEvent(
                    client_id=cid, qname="ads.example.", qtype="A", qclass="IN",
                    rcode="NOERROR", decision="BLOCK", reason_code="MATCHED_BLOCK_RULE",
                ),
            ]
        )
        await session.commit()

    listed = (await client.get("/api/v1/clients", headers=ADMIN_HEADERS)).json()["items"]
    assert len(listed) == 1
    item = listed[0]
    assert item["id"] == cid
    assert item["request_count"] == 2
    assert item["blocked_count"] == 1
    assert "token" not in item
    assert "token_hash" not in item


@pytest.mark.asyncio
async def test_patch_client_updates_name_and_profile(api_env):
    _, client, _ = api_env
    cid = (
        await client.post("/api/v1/clients", json={"name": "Old"}, headers=ADMIN_HEADERS)
    ).json()["id"]

    updated = await client.patch(
        f"/api/v1/clients/{cid}",
        json={"name": "New Name", "profile": "quarantined"},
        headers=ADMIN_HEADERS,
    )
    assert updated.status_code == 200
    assert updated.json()["name"] == "New Name"
    assert updated.json()["profile"] == "quarantined"


@pytest.mark.asyncio
async def test_patch_client_rejects_revocation_or_reactivation(api_env):
    _, client, _ = api_env
    cid = (
        await client.post("/api/v1/clients", json={"name": "Device"}, headers=ADMIN_HEADERS)
    ).json()["id"]

    bad_status = await client.patch(
        f"/api/v1/clients/{cid}",
        json={"status": "revoked"},
        headers=ADMIN_HEADERS,
    )
    assert bad_status.status_code == 400
    assert bad_status.json()["error"]["code"] == "INVALID_STATUS"

    await client.delete(f"/api/v1/clients/{cid}", headers=ADMIN_HEADERS)
    reactivate = await client.patch(
        f"/api/v1/clients/{cid}",
        json={"status": "active"},
        headers=ADMIN_HEADERS,
    )
    assert reactivate.status_code == 409
    assert reactivate.json()["error"]["code"] == "CLIENT_REVOKED"


@pytest.mark.asyncio
async def test_delete_client_soft_revokes_and_blocks_subsequent_doh(api_env):
    app, client, _ = api_env
    created = (
        await client.post("/api/v1/clients", json={"name": "Workstation"}, headers=ADMIN_HEADERS)
    ).json()
    cid = created["id"]
    token = created["token"]

    doh_ok = await client.post(
        f"/doh/{token}/dns-query",
        content=_make_dns_query("example.com"),
        headers={"Content-Type": DOH_MEDIA_TYPE},
    )
    assert doh_ok.status_code == 200

    revoked = await client.delete(f"/api/v1/clients/{cid}", headers=ADMIN_HEADERS)
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"
    assert revoked.json()["revoked_at"] is not None

    doh_denied = await client.post(
        f"/doh/{token}/dns-query",
        content=_make_dns_query("example.com"),
        headers={"Content-Type": DOH_MEDIA_TYPE},
    )
    assert doh_denied.status_code == 401

    # Historical query_events are preserved after soft revocation.
    async with app.state.sessionmaker() as session:
        count = (
            await session.execute(select(func.count(QueryEvent.id)).where(QueryEvent.client_id == cid))
        ).scalar_one()
    assert count == 1


# ---------------------------------------------------------------------------
# 3. Policies, Scoped Exceptions & Shadow Mode
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_create_and_list_policy_versions(api_env):
    _, client, _ = api_env
    created = await client.post(
        "/api/v1/policies/versions",
        json={
            "description": "Block trackers",
            "rules": [
                {"domain": "tracker.example", "match_type": "suffix", "action": "block", "category": "ads"}
            ],
        },
        headers=ADMIN_HEADERS,
    )
    assert created.status_code == 201
    v = created.json()
    assert v["is_active"] is False
    assert v["rules"][0]["domain"] == "tracker.example."

    listed = (await client.get("/api/v1/policies/versions", headers=ADMIN_HEADERS)).json()["items"]
    assert listed[0]["id"] == v["id"]
    assert listed[0]["is_shadow"] is False


@pytest.mark.asyncio
async def test_create_policy_version_validation_errors(api_env):
    _, client, _ = api_env
    # Invalid match_type
    r1 = await client.post(
        "/api/v1/policies/versions",
        json={"description": "bad", "rules": [{"domain": "a.example", "match_type": "regex", "action": "block"}]},
        headers=ADMIN_HEADERS,
    )
    assert r1.status_code == 400
    assert r1.json()["error"]["code"] == "INVALID_RULE"

    # Past expires_at
    past = (utc_now() - timedelta(minutes=5)).isoformat()
    r2 = await client.post(
        "/api/v1/policies/versions",
        json={"description": "past", "rules": [{"domain": "a.example", "expires_at": past}]},
        headers=ADMIN_HEADERS,
    )
    assert r2.status_code == 400
    assert r2.json()["error"]["code"] == "INVALID_EXPIRY"

    # Unknown client_id
    r3 = await client.post(
        "/api/v1/policies/versions",
        json={"description": "missing client", "rules": [{"domain": "a.example", "client_id": "no-such-id"}]},
        headers=ADMIN_HEADERS,
    )
    assert r3.status_code == 400
    assert r3.json()["error"]["code"] == "INVALID_CLIENT"


@pytest.mark.asyncio
async def test_activate_policy_version_immediately_affects_doh_and_persists_setting(api_env):
    app, client, _ = api_env
    enrolled = (
        await client.post("/api/v1/clients", json={"name": "Laptop"}, headers=ADMIN_HEADERS)
    ).json()
    token = enrolled["token"]

    draft = (
        await client.post(
            "/api/v1/policies/versions",
            json={
                "description": "Block evil.test",
                "rules": [{"domain": "evil.test", "match_type": "exact", "action": "block"}],
            },
            headers=ADMIN_HEADERS,
        )
    ).json()

    act = await client.post(
        f"/api/v1/policies/versions/{draft['id']}/activate",
        headers=ADMIN_HEADERS,
    )
    assert act.status_code == 200
    assert act.json()["is_active"] is True

    # DoH query for evil.test is immediately sinkholed (0.0.0.0).
    doh_resp = await client.post(
        f"/doh/{token}/dns-query",
        content=_make_dns_query("evil.test"),
        headers={"Content-Type": DOH_MEDIA_TYPE},
    )
    assert doh_resp.status_code == 200
    msg = dns.message.from_wire(doh_resp.content)
    assert str(msg.answer[0][0]) == "0.0.0.0"

    async with app.state.sessionmaker() as session:
        setting = await session.get(SystemSetting, "active_policy_version_id")
    assert setting is not None
    assert setting.value == str(draft["id"])


@pytest.mark.asyncio
async def test_scoped_temporary_exception_allows_blocked_domain_for_target_client_only(api_env):
    _, client, _ = api_env
    c1 = (await client.post("/api/v1/clients", json={"name": "C1"}, headers=ADMIN_HEADERS)).json()
    c2 = (await client.post("/api/v1/clients", json={"name": "C2"}, headers=ADMIN_HEADERS)).json()

    draft = (
        await client.post(
            "/api/v1/policies/versions",
            json={
                "description": "Block ads.test",
                "rules": [{"domain": "ads.test", "match_type": "suffix", "action": "block"}],
            },
            headers=ADMIN_HEADERS,
        )
    ).json()
    await client.post(f"/api/v1/policies/versions/{draft['id']}/activate", headers=ADMIN_HEADERS)

    exc = await client.post(
        "/api/v1/policies/exceptions",
        json={
            "client_id": c1["id"],
            "domain": "ads.test",
            "expires_in_minutes": 30,
            "reason": "Debugging ad SDK",
        },
        headers=ADMIN_HEADERS,
    )
    assert exc.status_code == 201
    assert exc.json()["exception_rule"]["category"] == "exception"
    assert exc.json()["exception_rule"]["client_id"] == c1["id"]

    # C1 is allowed (returns upstream 93.184.216.34); C2 remains blocked (0.0.0.0).
    r1 = await client.post(
        f"/doh/{c1['token']}/dns-query",
        content=_make_dns_query("ads.test"),
        headers={"Content-Type": DOH_MEDIA_TYPE},
    )
    r2 = await client.post(
        f"/doh/{c2['token']}/dns-query",
        content=_make_dns_query("ads.test"),
        headers={"Content-Type": DOH_MEDIA_TYPE},
    )
    assert str(dns.message.from_wire(r1.content).answer[0][0]) == "93.184.216.34"
    assert str(dns.message.from_wire(r2.content).answer[0][0]) == "0.0.0.0"


@pytest.mark.asyncio
async def test_scoped_exception_rejects_global_unbounded_or_empty_reason(api_env):
    _, client, _ = api_env
    c1 = (await client.post("/api/v1/clients", json={"name": "C1"}, headers=ADMIN_HEADERS)).json()

    # Global (missing client_id) rejected
    r_global = await client.post(
        "/api/v1/policies/exceptions",
        json={"domain": "ads.test", "expires_in_minutes": 15, "reason": "global attempt"},
        headers=ADMIN_HEADERS,
    )
    assert r_global.status_code == 400
    assert r_global.json()["error"]["code"] == "CLIENT_REQUIRED"

    # Unbounded (> 1440 min) rejected
    r_ttl = await client.post(
        "/api/v1/policies/exceptions",
        json={"client_id": c1["id"], "domain": "ads.test", "expires_in_minutes": 2000, "reason": "too long"},
        headers=ADMIN_HEADERS,
    )
    assert r_ttl.status_code == 400
    assert r_ttl.json()["error"]["code"] == "INVALID_EXPIRY"

    # Empty reason rejected
    r_reason = await client.post(
        "/api/v1/policies/exceptions",
        json={"client_id": c1["id"], "domain": "ads.test", "expires_in_minutes": 15, "reason": "   "},
        headers=ADMIN_HEADERS,
    )
    assert r_reason.status_code == 400
    assert r_reason.json()["error"]["code"] == "INVALID_REASON"


@pytest.mark.asyncio
async def test_shadow_start_evaluate_summary_and_stop(api_env):
    _, client, _ = api_env
    c1 = (await client.post("/api/v1/clients", json={"name": "ShadowClient"}, headers=ADMIN_HEADERS)).json()

    cand = (
        await client.post(
            "/api/v1/policies/versions",
            json={
                "description": "Shadow block shadow.test",
                "rules": [{"domain": "shadow.test", "match_type": "exact", "action": "block"}],
            },
            headers=ADMIN_HEADERS,
        )
    ).json()

    started = await client.post(
        "/api/v1/policies/shadow/start",
        json={"candidate_policy_version": cand["id"]},
        headers=ADMIN_HEADERS,
    )
    assert started.status_code == 200
    assert started.json()["shadow_policy_version_id"] == cand["id"]

    # Live query is allowed, shadow would block.
    doh_resp = await client.post(
        f"/doh/{c1['token']}/dns-query",
        content=_make_dns_query("shadow.test"),
        headers={"Content-Type": DOH_MEDIA_TYPE},
    )
    assert str(dns.message.from_wire(doh_resp.content).answer[0][0]) == "93.184.216.34"

    summary = (
        await client.get(f"/api/v1/policies/shadow/summary?version_id={cand['id']}", headers=ADMIN_HEADERS)
    ).json()
    assert summary["total_events"] == 1
    assert summary["newly_blocked"] == 1
    assert summary["top_changed_domains"][0]["qname"] == "shadow.test."

    stopped = await client.post("/api/v1/policies/shadow/stop", headers=ADMIN_HEADERS)
    assert stopped.status_code == 200
    assert stopped.json()["shadow_policy_version_id"] is None


@pytest.mark.asyncio
async def test_shadow_start_unknown_version_404(api_env):
    _, client, _ = api_env
    resp = await client.post(
        "/api/v1/policies/shadow/start",
        json={"candidate_policy_version": 99999},
        headers=ADMIN_HEADERS,
    )
    assert resp.status_code == 404
    assert resp.json()["error"]["code"] == "POLICY_VERSION_NOT_FOUND"


# ---------------------------------------------------------------------------
# 4. Events & Summary API
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_events_cursor_pagination_after_id_before_id_and_limit_cap(api_env):
    app, client, _ = api_env
    c1 = (await client.post("/api/v1/clients", json={"name": "FeedClient"}, headers=ADMIN_HEADERS)).json()

    async with app.state.sessionmaker() as session:
        session.add_all(
            [
                QueryEvent(
                    client_id=c1["id"], qname=f"d{i}.example.", qtype="A", qclass="IN",
                    rcode="NOERROR", decision="ALLOW", reason_code="DEFAULT_ALLOW",
                )
                for i in range(5)
            ]
        )
        await session.commit()

    page1 = (await client.get("/api/v1/events?limit=2", headers=ADMIN_HEADERS)).json()
    assert len(page1["items"]) == 2
    assert page1["has_more"] is True
    assert page1["next_cursor"] == page1["items"][-1]["id"]
    assert page1["items"][0]["client_name"] == "FeedClient"

    page2 = (
        await client.get(f"/api/v1/events?before_id={page1['next_cursor']}&limit=2", headers=ADMIN_HEADERS)
    ).json()
    assert len(page2["items"]) == 2
    assert page2["items"][0]["id"] < page1["items"][-1]["id"]

    # Incremental polling with after_id
    inc = (
        await client.get(f"/api/v1/events?after_id={page2['items'][0]['id']}", headers=ADMIN_HEADERS)
    ).json()
    assert len(inc["items"]) == 2
    assert inc["latest_id"] == page1["latest_id"]

    # Limit > 500 is capped cleanly without error
    capped = await client.get("/api/v1/events?limit=1000", headers=ADMIN_HEADERS)
    assert capped.status_code == 200
    assert len(capped.json()["items"]) == 5


@pytest.mark.asyncio
async def test_events_filters_and_clear_data(api_env):
    app, client, _ = api_env
    c1 = (await client.post("/api/v1/clients", json={"name": "FilterClient"}, headers=ADMIN_HEADERS)).json()
    now = utc_now()

    async with app.state.sessionmaker() as session:
        session.add_all(
            [
                QueryEvent(
                    received_at=now, client_id=c1["id"], qname="Metrics.Tracker.Test.", qtype="A",
                    qclass="IN", rcode="NOERROR", decision="BLOCK", reason_code="MATCHED_BLOCK_RULE",
                ),
                QueryEvent(
                    received_at=now, client_id=c1["id"], qname="missing.test.", qtype="A",
                    qclass="IN", rcode="NXDOMAIN", decision="ALLOW", reason_code="DEFAULT_ALLOW",
                ),
            ]
        )
        session.add(
            AnomalyAlert(
                client_id=c1["id"], window_start=now - timedelta(minutes=5), window_end=now,
                score=85, severity="HIGH", indicator_json="{}", sample_names_json="[]", status="open",
            )
        )
        await session.commit()

    filtered = (
        await client.get("/api/v1/events?action=block&qname=tracker", headers=ADMIN_HEADERS)
    ).json()["items"]
    assert len(filtered) == 1
    assert filtered[0]["qname"] == "Metrics.Tracker.Test."

    nx = (await client.get("/api/v1/events?rcode=nxdomain", headers=ADMIN_HEADERS)).json()["items"]
    assert len(nx) == 1

    cleared = (
        await client.delete("/api/v1/events?include_alerts=true", headers=ADMIN_HEADERS)
    ).json()
    assert cleared == {"deleted_events": 2, "deleted_alerts": 1}


@pytest.mark.asyncio
async def test_summary_metrics_latency_ratios_and_top_blocked(api_env):
    app, client, _ = api_env
    c1 = (await client.post("/api/v1/clients", json={"name": "SumClient"}, headers=ADMIN_HEADERS)).json()
    now = utc_now()

    async with app.state.sessionmaker() as session:
        session.add_all(
            [
                QueryEvent(
                    received_at=now, client_id=c1["id"], qname="ok.test.", qtype="A", qclass="IN",
                    rcode="NOERROR", decision="ALLOW", reason_code="DEFAULT_ALLOW",
                    cache_hit=True, total_latency_ms=1.0,
                ),
                QueryEvent(
                    received_at=now, client_id=c1["id"], qname="up.test.", qtype="A", qclass="IN",
                    rcode="NOERROR", decision="ALLOW", reason_code="DEFAULT_ALLOW",
                    cache_hit=False, upstream_latency_ms=20.0, total_latency_ms=22.0,
                ),
                QueryEvent(
                    received_at=now, client_id=c1["id"], qname="bad.test.", qtype="A", qclass="IN",
                    rcode="NOERROR", decision="BLOCK", reason_code="MATCHED_BLOCK_RULE",
                    cache_hit=False, total_latency_ms=0.5,
                ),
            ]
        )
        await session.commit()

    summary = (await client.get("/api/v1/summary?hours=24", headers=ADMIN_HEADERS)).json()
    assert summary["total_queries"] == 3
    assert summary["allowed_count"] == 2
    assert summary["blocked_count"] == 1
    assert summary["blocked_ratio"] == round(1 / 3, 4)
    assert summary["cache"]["event_cache_hits"] == 1
    assert summary["latency_ms"]["cached"]["median"] == 1.0
    assert summary["latency_ms"]["upstream"]["avg"] == 22.0
    assert summary["latency_ms"]["blocked"]["p95"] == 0.5
    assert summary["active_clients_count"] == 1
    assert summary["top_blocked_domains"] == [{"domain": "bad.test.", "count": 1}]


@pytest.mark.asyncio
async def test_summary_invalid_hours_rejected(api_env):
    _, client, _ = api_env
    resp = await client.get("/api/v1/summary?hours=500", headers=ADMIN_HEADERS)
    assert resp.status_code == 400
    assert resp.json()["error"]["code"] == "INVALID_HOURS"


# ---------------------------------------------------------------------------
# 5. Alerts & Settings API
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_alerts_list_filters_and_acknowledge_dismiss(api_env):
    app, client, _ = api_env
    c1 = (await client.post("/api/v1/clients", json={"name": "AlertClient"}, headers=ADMIN_HEADERS)).json()
    now = utc_now()

    async with app.state.sessionmaker() as session:
        al = AnomalyAlert(
            client_id=c1["id"],
            window_start=now - timedelta(minutes=5),
            window_end=now,
            score=90,
            severity="HIGH",
            indicator_json=json.dumps({"entropy_score": 0.92}),
            sample_names_json=json.dumps(["a1b2c3d4.evil.test."]),
            status="open",
        )
        session.add(al)
        await session.commit()
        alert_id = al.id

    listed = (await client.get("/api/v1/alerts?status=open&severity=HIGH", headers=ADMIN_HEADERS)).json()["items"]
    assert len(listed) == 1
    assert listed[0]["client_name"] == "AlertClient"
    assert listed[0]["indicators"] == {"entropy_score": 0.92}
    assert listed[0]["sample_names"] == ["a1b2c3d4.evil.test."]

    acked = await client.patch(
        f"/api/v1/alerts/{alert_id}",
        json={"status": "acknowledged"},
        headers=ADMIN_HEADERS,
    )
    assert acked.status_code == 200
    assert acked.json()["status"] == "acknowledged"

    dismissed = await client.patch(
        f"/api/v1/alerts/{alert_id}",
        json={"status": "dismissed"},
        headers=ADMIN_HEADERS,
    )
    assert dismissed.status_code == 200
    assert dismissed.json()["status"] == "dismissed"


@pytest.mark.asyncio
async def test_settings_get_and_patch_safe_knobs_and_reject_upstream(api_env):
    app, client, _ = api_env
    initial = (await client.get("/api/v1/settings", headers=ADMIN_HEADERS)).json()
    assert "upstream_doh_url" in initial
    assert "local_admin_token" not in initial

    rejected = await client.patch(
        "/api/v1/settings",
        json={"upstream_doh_url": "https://evil.example/dns-query"},
        headers=ADMIN_HEADERS,
    )
    assert rejected.status_code == 400
    assert rejected.json()["error"]["code"] == "UPSTREAM_IMMUTABLE"

    updated = await client.patch(
        "/api/v1/settings",
        json={
            "event_retention_days": 14,
            "anomaly_min_events": 25,
            "client_rate_limit_rps": 50.0,
            "client_rate_limit_burst": 100,
        },
        headers=ADMIN_HEADERS,
    )
    assert updated.status_code == 200
    data = updated.json()
    assert data["event_retention_days"] == 14
    assert data["anomaly_min_events"] == 25
    assert app.state.anomaly_detector.min_events == 25
    assert app.state.rate_limiter.rps == 50.0
    assert app.state.rate_limiter.burst == 100.0

    async with app.state.sessionmaker() as session:
        persisted = await session.get(SystemSetting, "event_retention_days")
    assert persisted is not None
    assert persisted.value == "14"


# ---------------------------------------------------------------------------
# 6. Simulations Replay API
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_replay_endpoint_returns_exact_impact_without_activating_candidate(api_env):
    app, client, fake_upstream = api_env
    c1 = (await client.post("/api/v1/clients", json={"name": "ReplayClient"}, headers=ADMIN_HEADERS)).json()
    now = utc_now()

    async with app.state.sessionmaker() as session:
        session.add_all(
            [
                QueryEvent(
                    received_at=now - timedelta(minutes=10), client_id=c1["id"], qname="ads.test.",
                    qtype="A", qclass="IN", rcode="NOERROR", decision="ALLOW", reason_code="DEFAULT_ALLOW",
                ),
                QueryEvent(
                    received_at=now - timedelta(minutes=5), client_id=c1["id"], qname="safe.test.",
                    qtype="A", qclass="IN", rcode="NOERROR", decision="ALLOW", reason_code="DEFAULT_ALLOW",
                ),
            ]
        )
        await session.commit()

    cand = (
        await client.post(
            "/api/v1/policies/versions",
            json={
                "description": "Candidate block ads.test",
                "rules": [{"domain": "ads.test", "match_type": "exact", "action": "block"}],
            },
            headers=ADMIN_HEADERS,
        )
    ).json()

    calls_before = fake_upstream.calls
    active_before = app.state.policy_engine.snapshot.version_id

    replay = await client.post(
        "/api/v1/simulations/replay",
        json={
            "since": (now - timedelta(hours=1)).isoformat(),
            "until": (now + timedelta(minutes=1)).isoformat(),
            "candidate_policy_version": cand["id"],
        },
        headers=ADMIN_HEADERS,
    )
    assert replay.status_code == 200
    body = replay.json()
    assert body["candidate_policy_version"] == cand["id"]
    assert body["total_events"] == 2
    assert body["newly_blocked"] == 1
    assert body["unchanged"] == 1
    assert body["affected_clients"] == 1
    assert body["top_changed_domains"][0]["qname"] == "ads.test."
    # Zero upstream calls and active policy unchanged.
    assert fake_upstream.calls == calls_before
    assert app.state.policy_engine.snapshot.version_id == active_before


@pytest.mark.asyncio
async def test_replay_endpoint_validates_time_range_and_unknown_version(api_env):
    _, client, _ = api_env
    now = utc_now()

    # since >= until
    r1 = await client.post(
        "/api/v1/simulations/replay",
        json={"since": now.isoformat(), "until": now.isoformat(), "candidate_policy_version": 1},
        headers=ADMIN_HEADERS,
    )
    assert r1.status_code == 400
    assert r1.json()["error"]["code"] == "INVALID_TIME_RANGE"

    # > 30 days
    r2 = await client.post(
        "/api/v1/simulations/replay",
        json={
            "since": (now - timedelta(days=31)).isoformat(),
            "until": now.isoformat(),
            "candidate_policy_version": 1,
        },
        headers=ADMIN_HEADERS,
    )
    assert r2.status_code == 400
    assert r2.json()["error"]["code"] == "TIME_RANGE_TOO_LARGE"

    # Unknown version
    r3 = await client.post(
        "/api/v1/simulations/replay",
        json={
            "since": (now - timedelta(hours=1)).isoformat(),
            "until": now.isoformat(),
            "candidate_policy_version": 99999,
        },
        headers=ADMIN_HEADERS,
    )
    assert r3.status_code == 404
    assert r3.json()["error"]["code"] == "POLICY_VERSION_NOT_FOUND"


@pytest.mark.asyncio
async def test_enroll_client_falls_back_to_forwarded_headers_when_public_base_unset(api_env):
    app, client, _ = api_env
    app.state.settings.PUBLIC_BASE_URL = None
    resp = await client.post(
        "/api/v1/clients",
        json={"name": "ForwardedClient"},
        headers={
            **ADMIN_HEADERS,
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Host": "proxy.local:8443",
        },
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["doh_url"] == f"https://proxy.local:8443/doh/{data['token']}/dns-query"


def test_create_admin_script_outputs_strong_token(capsys: pytest.CaptureFixture[str]):
    from scripts.create_admin import main

    main()
    out = capsys.readouterr().out
    assert "LOCAL_ADMIN_TOKEN=" in out
    token_line = next(line for line in out.splitlines() if "LOCAL_ADMIN_TOKEN=" in line)
    token_val = token_line.split("LOCAL_ADMIN_TOKEN=", 1)[1].strip()
    assert len(token_val) >= 32
