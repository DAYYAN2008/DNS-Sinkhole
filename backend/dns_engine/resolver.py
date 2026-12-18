"""Full DNS resolution pipeline (Phase 3): policy -> cache -> upstream -> CNAME -> store."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable

import dns.message
import dns.rcode
from sqlalchemy import update

from backend.database.models import Client, QueryEvent, utc_now
from backend.dns_engine.cache import CacheKey, DNSCache
from backend.dns_engine.parser import ParsedDNSQuery
from backend.dns_engine.response_builder import build_servfail_response, build_sinkhole_response
from backend.dns_engine.upstream import (
    UpstreamFailureError,
    UpstreamInvalidResponseError,
    UpstreamTimeoutError,
)
from backend.intelligence.alerts import AnomalyDetector
from backend.security.policy_engine import BLOCK, PolicyEngine

logger = logging.getLogger("sinkmesh.resolver")


class DNSResolver:
    def __init__(self, policy_engine, cache: DNSCache, upstream_client, cname_inspector,
                 session_factory, settings, storage_health_callback: Callable[[bool], None] | None = None,
                 anomaly_detector: AnomalyDetector | None = None):
        self.policy_engine: PolicyEngine = policy_engine
        self.cache = cache
        self.upstream = upstream_client
        self.cname_inspector = cname_inspector
        self.session_factory = session_factory
        self.settings = settings
        self._storage_health = storage_health_callback or (lambda degraded: None)
        self.anomaly_detector = anomaly_detector

    @staticmethod
    def cache_key(parsed: ParsedDNSQuery) -> CacheKey:
        return (parsed.qname, int(parsed.qtype), int(parsed.qclass),
                parsed.dnssec_ok, parsed.checking_disabled)

    async def _record(self, client: Client, parsed: ParsedDNSQuery, started: float, *, decision: str,
                      reason_code: str, rcode: str, policy_version_id: int | None = None,
                      matched_rule_id: str | None = None, shadow_decision: str | None = None,
                      shadow_policy_version_id: int | None = None, cache_hit: bool = False,
                      upstream_latency_ms: float | None = None, touch: bool = False) -> None:
        """Persist a QueryEvent; never raises (storage failure => degraded flag)."""
        try:
            async with self.session_factory() as session:
                session.add(QueryEvent(
                    client_id=client.id, qname=parsed.qname, qtype=parsed.qtype_text,
                    qclass=parsed.qclass_text, rcode=rcode, decision=decision,
                    reason_code=reason_code, matched_rule_id=matched_rule_id,
                    policy_version_id=policy_version_id, shadow_decision=shadow_decision,
                    shadow_policy_version_id=shadow_policy_version_id, cache_hit=cache_hit,
                    upstream_latency_ms=upstream_latency_ms,
                    total_latency_ms=(time.perf_counter() - started) * 1000.0,
                ))
                if touch:
                    await session.execute(
                        update(Client).where(Client.id == client.id).values(last_seen_at=utc_now()))
                await session.commit()
            self._storage_health(False)
        except Exception as exc:  # noqa: BLE001 - DNS service must survive storage faults
            self._storage_health(True)
            logger.error("query event storage failed: %s", type(exc).__name__)

    async def _observe_anomaly(self, client: Client, parsed: ParsedDNSQuery, *, rcode: str,
                               decision: str) -> None:
        """Evaluate behavioural anomaly window and persist alert if emitted; never raises."""
        if self.anomaly_detector is None:
            return
        try:
            alert_data = self.anomaly_detector.evaluate_event(
                client_id=client.id,
                qname=parsed.qname,
                qtype=parsed.qtype_text,
                rcode=rcode,
                decision=decision,
            )
        except Exception as exc:  # noqa: BLE001 - DNS wire path must never fail on telemetry
            logger.error("anomaly evaluation failed: %s", type(exc).__name__)
            return
        if alert_data is None:
            return
        try:
            async with self.session_factory() as session:
                await self.anomaly_detector.persist_alert(session, alert_data)
        except Exception as exc:  # noqa: BLE001 - mark storage degraded and preserve DNS response
            self._storage_health(True)
            logger.error("anomaly alert storage failed: %s", type(exc).__name__)

    async def record_rate_limited_and_build_servfail(self, parsed: ParsedDNSQuery, client: Client) -> bytes:
        started = time.perf_counter()
        await self._record(client, parsed, started, decision="RATE_LIMITED",
                           reason_code="RATE_LIMITED", rcode="SERVFAIL")
        return build_servfail_response(parsed).to_wire()

    async def handle_query(self, parsed: ParsedDNSQuery, raw_wire: bytes, client: Client) -> bytes:
        started = time.perf_counter()
        profile = client.profile

        # Passive shadow evaluation (never affects live response, cache, or upstream).
        shadow_action: str | None = None
        shadow_version_id: int | None = None
        evaluate_shadow = getattr(self.policy_engine, "evaluate_shadow", None)
        if evaluate_shadow is not None:
            try:
                shadow_res = evaluate_shadow(parsed.name, client.id, profile)
                if shadow_res is not None:
                    shadow_action = shadow_res.action
                    shadow_version_id = shadow_res.policy_version_id
            except Exception as exc:  # noqa: BLE001
                logger.error("shadow policy evaluation failed: %s", type(exc).__name__)

        # 1. Policy first, before any cache access.
        decision = self.policy_engine.evaluate(parsed.name, client.id, profile)
        if decision.action == BLOCK:
            wire = build_sinkhole_response(parsed, self.settings.SINKHOLE_TTL_SECONDS).to_wire()
            await self._record(client, parsed, started, decision="BLOCK", reason_code=decision.reason_code,
                               rcode="NOERROR", policy_version_id=decision.policy_version_id,
                               matched_rule_id=decision.matched_rule_id, shadow_decision=shadow_action,
                               shadow_policy_version_id=shadow_version_id, touch=True)
            await self._observe_anomaly(client, parsed, rcode="NOERROR", decision="BLOCK")
            return wire

        # 2. Cache lookup.
        key = self.cache_key(parsed)
        use_cache = not parsed.has_unsupported_edns_options
        response = self.cache.get(key, parsed.message.id) if use_cache else None
        cache_hit = response is not None
        resp_wire: bytes | None = None
        upstream_ms: float | None = None

        # 3. Upstream on miss.
        if response is None:
            try:
                response, resp_wire, upstream_ms = await self.upstream.forward(raw_wire)
            except (UpstreamTimeoutError, UpstreamFailureError, UpstreamInvalidResponseError) as err:
                await self._record(client, parsed, started, decision="ERROR", reason_code=err.reason_code,
                                   rcode="SERVFAIL", policy_version_id=decision.policy_version_id,
                                   shadow_decision=shadow_action, shadow_policy_version_id=shadow_version_id)
                await self._observe_anomaly(client, parsed, rcode="SERVFAIL", decision="ERROR")
                return build_servfail_response(parsed).to_wire()

        # 4. CNAME inspection (cache hits and fresh responses alike).
        result = self.cname_inspector.inspect(parsed.name, response, self.policy_engine, client.id, profile)
        if result.status == "invalid":
            await self._record(client, parsed, started, decision="ERROR", reason_code="CNAME_CHAIN_INVALID",
                               rcode="SERVFAIL", policy_version_id=decision.policy_version_id,
                               shadow_decision=shadow_action, shadow_policy_version_id=shadow_version_id,
                               cache_hit=cache_hit, upstream_latency_ms=upstream_ms)
            await self._observe_anomaly(client, parsed, rcode="SERVFAIL", decision="ERROR")
            return build_servfail_response(parsed).to_wire()
        if result.status == "blocked":
            wire = build_sinkhole_response(parsed, self.settings.SINKHOLE_TTL_SECONDS).to_wire()
            await self._record(client, parsed, started, decision="BLOCK", reason_code="CNAME_TARGET_BLOCKED",
                               rcode="NOERROR", policy_version_id=result.decision.policy_version_id,
                               matched_rule_id=result.decision.matched_rule_id, shadow_decision=shadow_action,
                               shadow_policy_version_id=shadow_version_id, cache_hit=cache_hit,
                               upstream_latency_ms=upstream_ms, touch=True)
            await self._observe_anomaly(client, parsed, rcode="NOERROR", decision="BLOCK")
            return wire

        # 5. Cache store on allowed miss.
        if not cache_hit and use_cache:
            self.cache.put(key, response)

        if resp_wire is None:
            resp_wire = response.to_wire()
        rcode_text = dns.rcode.to_text(response.rcode())
        await self._record(client, parsed, started, decision="ALLOW", reason_code=decision.reason_code,
                           rcode=rcode_text,
                           policy_version_id=decision.policy_version_id,
                           matched_rule_id=decision.matched_rule_id, shadow_decision=shadow_action,
                           shadow_policy_version_id=shadow_version_id, cache_hit=cache_hit,
                           upstream_latency_ms=upstream_ms, touch=True)
        await self._observe_anomaly(client, parsed, rcode=rcode_text, decision="ALLOW")
        return resp_wire
