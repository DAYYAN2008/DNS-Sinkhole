"""RFC 8484 DoH route (Phase 2: auth + rate limit + direct upstream forward)."""

from __future__ import annotations

import logging
import time

import dns.rcode
from fastapi import APIRouter, HTTPException, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database.models import QueryEvent
from backend.dns_engine.parser import (
    DNSParseError,
    ParsedDNSQuery,
    decode_doh_get_parameter,
    parse_dns_query,
)
from backend.dns_engine.response_builder import build_servfail_response
from backend.dns_engine.upstream import (
    DOH_MEDIA_TYPE,
    UpstreamFailureError,
    UpstreamInvalidResponseError,
    UpstreamTimeoutError,
)

logger = logging.getLogger("sinkmesh.doh")
router = APIRouter()
_HEADERS = {"Cache-Control": "no-store"}


def _dns_response(wire: bytes) -> Response:
    return Response(content=wire, media_type=DOH_MEDIA_TYPE, headers=_HEADERS)


async def _record(request: Request, session: AsyncSession, client_id: str, parsed: ParsedDNSQuery,
                  started: float, *, decision: str, reason_code: str, rcode: str,
                  upstream_latency_ms: float | None = None, touch: bool = False) -> None:
    """Persist a QueryEvent; never raises (storage failure => degraded flag)."""
    try:
        session.add(QueryEvent(
            client_id=client_id, qname=parsed.qname, qtype=parsed.qtype_text,
            qclass=parsed.qclass_text, rcode=rcode, decision=decision, reason_code=reason_code,
            cache_hit=False, upstream_latency_ms=upstream_latency_ms,
            total_latency_ms=(time.perf_counter() - started) * 1000.0,
        ))
        await session.commit()
        if touch:
            await request.app.state.auth.touch_last_seen(session, client_id)
        request.app.state.storage_degraded = False
    except Exception as exc:  # noqa: BLE001 - DNS service must survive storage faults
        request.app.state.storage_degraded = True
        logger.error("query event storage failed: %s", type(exc).__name__)
        try:
            await session.rollback()
        except Exception:  # noqa: BLE001
            pass


@router.api_route("/doh/{token}/dns-query", methods=["GET", "POST"])
async def doh_query(token: str, request: Request) -> Response:
    started = time.perf_counter()
    state = request.app.state
    settings = state.settings

    async with state.sessionmaker() as session:
        client = await state.auth.authenticate(session, token)
        if client is None:
            raise HTTPException(status_code=401, detail="invalid client")
        client_id = client.id

        if request.method == "POST":
            ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
            if ctype != DOH_MEDIA_TYPE:
                raise HTTPException(status_code=415, detail="unsupported media type")
            wire = await request.body()
            if len(wire) > settings.MAX_DOH_QUERY_BYTES:
                raise HTTPException(status_code=400, detail="query too large")
        else:
            values = request.query_params.getlist("dns")
            if len(values) != 1:
                raise HTTPException(status_code=400, detail="exactly one dns parameter required")
            try:
                wire = decode_doh_get_parameter(values[0])
            except DNSParseError:
                raise HTTPException(status_code=400, detail="invalid dns parameter") from None

        try:
            parsed = parse_dns_query(wire, settings.MAX_DOH_QUERY_BYTES)
        except DNSParseError:
            raise HTTPException(status_code=400, detail="invalid dns message") from None

        if not state.rate_limiter.allow(client_id):
            await _record(request, session, client_id, parsed, started, decision="RATE_LIMITED",
                          reason_code="RATE_LIMITED", rcode="SERVFAIL")
            return _dns_response(build_servfail_response(parsed).to_wire())

        try:
            resp, resp_wire, upstream_ms = await state.upstream.forward(wire)
        except (UpstreamTimeoutError, UpstreamFailureError, UpstreamInvalidResponseError) as err:
            await _record(request, session, client_id, parsed, started, decision="ERROR",
                          reason_code=err.reason_code, rcode="SERVFAIL")
            return _dns_response(build_servfail_response(parsed).to_wire())

        await _record(request, session, client_id, parsed, started, decision="ALLOW",
                      reason_code="UPSTREAM_FORWARDED", rcode=dns.rcode.to_text(resp.rcode()),
                      upstream_latency_ms=upstream_ms, touch=True)
        return _dns_response(resp_wire)