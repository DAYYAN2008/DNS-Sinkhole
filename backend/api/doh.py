"""RFC 8484 DoH route: thin adapter (auth, transport decoding) over DNSResolver."""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request, Response

from backend.dns_engine.parser import DNSParseError, decode_doh_get_parameter, parse_dns_query
from backend.dns_engine.upstream import DOH_MEDIA_TYPE

router = APIRouter()
_HEADERS = {"Cache-Control": "no-store"}


def _dns_response(wire: bytes) -> Response:
    return Response(content=wire, media_type=DOH_MEDIA_TYPE, headers=_HEADERS)


@router.api_route("/doh/{token}/dns-query", methods=["GET", "POST"])
async def doh_query(token: str, request: Request) -> Response:
    state = request.app.state
    settings = state.settings

    async with state.sessionmaker() as session:
        client = await state.auth.authenticate(session, token)
    if client is None:
        raise HTTPException(status_code=401, detail="invalid client")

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

    resolver = state.resolver
    if not state.rate_limiter.allow(client.id):
        return _dns_response(await resolver.record_rate_limited_and_build_servfail(parsed, client))
    return _dns_response(await resolver.handle_query(parsed, wire, client))
