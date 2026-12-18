"""Offline tests for the upstream DoH client using httpx.MockTransport."""

from __future__ import annotations

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import httpx
import pytest

from backend.config import Settings
from backend.dns_engine.upstream import (
    DOH_MEDIA_TYPE,
    UpstreamDoHClient,
    UpstreamError,
    UpstreamFailureError,
    UpstreamInvalidResponseError,
    UpstreamTimeoutError,
)
from backend.tests.helpers import make_query

UPSTREAM_URL = "https://upstream.example.test/dns-query"


def answer_for(wire: bytes, address: str = "192.0.2.10") -> bytes:
    """Build a realistic upstream answer to the given query wire."""
    query = dns.message.from_wire(wire)
    response = dns.message.make_response(query)
    response.flags |= dns.flags.RA
    q = query.question[0]
    if q.rdtype == dns.rdatatype.A:
        response.answer.append(dns.rrset.from_text(q.name, 300, "IN", "A", address))
    return response.to_wire()


def dns_reply(body: bytes, *, status: int = 200, content_type: str = DOH_MEDIA_TYPE) -> httpx.Response:
    return httpx.Response(status, content=body, headers={"Content-Type": content_type})


def make_client(settings: Settings, handler) -> UpstreamDoHClient:
    return UpstreamDoHClient(settings, transport=httpx.MockTransport(handler))


@pytest.fixture
def query_wire() -> bytes:
    return make_query("allowed.example.test.", "A").to_wire()


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_valid_roundtrip(test_settings, query_wire):
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return dns_reply(answer_for(request.content))

    async with make_client(test_settings, handler) as client:
        message, raw, latency_ms = await client.forward(query_wire)

    assert len(seen) == 1
    request = seen[0]
    assert request.method == "POST"
    assert str(request.url) == UPSTREAM_URL
    assert request.headers["content-type"] == DOH_MEDIA_TYPE
    assert request.headers["accept"] == DOH_MEDIA_TYPE
    assert request.content == query_wire  # original wire forwarded unchanged

    assert isinstance(message, dns.message.Message)
    assert message.flags & dns.flags.QR
    assert message.id == 0x1234
    assert message.rcode() == dns.rcode.NOERROR
    assert message.answer[0][0].address == "192.0.2.10"
    assert raw == answer_for(query_wire)
    assert isinstance(latency_ms, float) and latency_ms >= 0


@pytest.mark.asyncio
async def test_content_type_parameters_are_ignored(test_settings, query_wire):
    def handler(request):
        return dns_reply(answer_for(request.content), content_type="Application/DNS-Message; charset=utf-8")

    async with make_client(test_settings, handler) as client:
        message, _, _ = await client.forward(query_wire)
    assert message.rcode() == dns.rcode.NOERROR


@pytest.mark.asyncio
async def test_nxdomain_upstream_answer_is_valid(test_settings, query_wire):
    def handler(request):
        response = dns.message.make_response(dns.message.from_wire(request.content))
        response.set_rcode(dns.rcode.NXDOMAIN)
        return dns_reply(response.to_wire())

    async with make_client(test_settings, handler) as client:
        message, _, _ = await client.forward(query_wire)
    assert message.rcode() == dns.rcode.NXDOMAIN


@pytest.mark.asyncio
async def test_size_limit_boundary(query_wire):
    body_len = len(answer_for(query_wire))

    def handler(request):
        return dns_reply(answer_for(request.content))

    at_limit = Settings(_env_file=None, UPSTREAM_DOH_URL=UPSTREAM_URL, MAX_UPSTREAM_RESPONSE_BYTES=body_len)
    async with make_client(at_limit, handler) as client:
        _, raw, _ = await client.forward(query_wire)
    assert len(raw) == body_len

    below = Settings(_env_file=None, UPSTREAM_DOH_URL=UPSTREAM_URL, MAX_UPSTREAM_RESPONSE_BYTES=body_len - 1)
    async with make_client(below, handler) as client:
        with pytest.raises(UpstreamInvalidResponseError):
            await client.forward(query_wire)


# ---------------------------------------------------------------------------
# Transport / HTTP failures
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_timeout_raises_timeout_error(test_settings, query_wire):
    def handler(request):
        raise httpx.ReadTimeout("simulated timeout", request=request)

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamTimeoutError) as info:
            await client.forward(query_wire)
    assert info.value.reason_code == "UPSTREAM_TIMEOUT"


@pytest.mark.asyncio
async def test_connect_timeout_raises_timeout_error(test_settings, query_wire):
    def handler(request):
        raise httpx.ConnectTimeout("simulated connect timeout", request=request)

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamTimeoutError):
            await client.forward(query_wire)


@pytest.mark.asyncio
async def test_connection_error_raises_failure(test_settings, query_wire):
    def handler(request):
        raise httpx.ConnectError("simulated refusal", request=request)

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamFailureError):
            await client.forward(query_wire)


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [500, 502, 503, 404, 301, 204])
async def test_non_200_raises_failure(test_settings, query_wire, status):
    def handler(request):
        return dns_reply(answer_for(request.content), status=status)

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamFailureError) as info:
            await client.forward(query_wire)
    assert info.value.reason_code == "UPSTREAM_FAILURE"


# ---------------------------------------------------------------------------
# Invalid upstream payloads
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
@pytest.mark.parametrize("content_type", ["text/html", "application/json", "application/dns-json", ""])
async def test_wrong_content_type(test_settings, query_wire, content_type):
    def handler(request):
        return dns_reply(answer_for(request.content), content_type=content_type)

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamInvalidResponseError) as info:
            await client.forward(query_wire)
    assert info.value.reason_code == "UPSTREAM_INVALID_RESPONSE"


@pytest.mark.asyncio
async def test_oversized_response_with_content_length(test_settings, query_wire):
    def handler(request):
        return dns_reply(answer_for(request.content) + b"\x00" * 16384)

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamInvalidResponseError):
            await client.forward(query_wire)


@pytest.mark.asyncio
async def test_oversized_streamed_response_without_content_length(test_settings, query_wire):
    async def chunks():
        for _ in range(5):
            yield b"\x00" * 4096  # 20 KiB total > 16 KiB

    def handler(request):
        return httpx.Response(200, headers={"Content-Type": DOH_MEDIA_TYPE}, content=chunks())

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamInvalidResponseError):
            await client.forward(query_wire)


@pytest.mark.asyncio
async def test_too_short_response(test_settings, query_wire):
    def handler(request):
        return dns_reply(b"\x12\x34\x81\x80")

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamInvalidResponseError):
            await client.forward(query_wire)


@pytest.mark.asyncio
@pytest.mark.parametrize("body", [b"\xff" * 40, b"<html>error page</html>"])
async def test_malformed_wire(test_settings, query_wire, body):
    def handler(request):
        return dns_reply(body)

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamInvalidResponseError):
            await client.forward(query_wire)


@pytest.mark.asyncio
async def test_trailing_junk_rejected(test_settings, query_wire):
    def handler(request):
        return dns_reply(answer_for(request.content) + b"junk")

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamInvalidResponseError):
            await client.forward(query_wire)


@pytest.mark.asyncio
async def test_query_instead_of_response(test_settings, query_wire):
    def handler(request):
        return dns_reply(request.content)  # echoes the query (QR=0)

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamInvalidResponseError):
            await client.forward(query_wire)


@pytest.mark.asyncio
async def test_mismatched_transaction_id(test_settings, query_wire):
    def handler(request):
        response = dns.message.from_wire(answer_for(request.content))
        response.id = 0x9999
        return dns_reply(response.to_wire())

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamInvalidResponseError):
            await client.forward(query_wire)


@pytest.mark.asyncio
async def test_mismatched_question(test_settings, query_wire):
    def handler(request):
        other = make_query("other.example.test.", "A")
        return dns_reply(answer_for(other.to_wire()))

    async with make_client(test_settings, handler) as client:
        with pytest.raises(UpstreamInvalidResponseError):
            await client.forward(query_wire)


@pytest.mark.asyncio
async def test_rejects_invalid_input_wire(test_settings):
    async with make_client(test_settings, lambda r: dns_reply(b"")) as client:
        with pytest.raises(ValueError):
            await client.forward(b"\x00" * 5)


def test_error_hierarchy():
    for exc in (UpstreamTimeoutError, UpstreamFailureError, UpstreamInvalidResponseError):
        assert issubclass(exc, UpstreamError)


# ---------------------------------------------------------------------------
# Health check / lifecycle
# ---------------------------------------------------------------------------
@pytest.mark.asyncio
async def test_check_health_ok(test_settings):
    seen: list[dns.message.Message] = []

    def handler(request):
        seen.append(dns.message.from_wire(request.content))
        return dns_reply(answer_for(request.content))

    async with make_client(test_settings, handler) as client:
        ok, latency_ms, error = await client.check_health()

    assert ok is True
    assert latency_ms is not None and latency_ms >= 0
    assert error is None
    assert seen[0].question[0].name.to_text() == "example.com."
    assert seen[0].question[0].rdtype == dns.rdatatype.A


@pytest.mark.asyncio
async def test_check_health_degraded_does_not_raise(test_settings):
    def handler(request):
        raise httpx.ReadTimeout("simulated", request=request)

    async with make_client(test_settings, handler) as client:
        ok, latency_ms, error = await client.check_health()

    assert ok is False
    assert latency_ms is None
    assert error is not None and error.startswith("UPSTREAM_TIMEOUT")


@pytest.mark.asyncio
async def test_close(test_settings):
    client = make_client(test_settings, lambda r: dns_reply(b""))
    assert client.is_closed is False
    assert client.url == UPSTREAM_URL
    await client.close()
    assert client.is_closed is True
