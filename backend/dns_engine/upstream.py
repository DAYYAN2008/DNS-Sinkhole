"""Async upstream DNS-over-HTTPS client (Spec Sections 5.5, 18.1, 18.2).

The upstream URL is fixed by configuration; requests never choose their own
upstream. Original DNS wire bytes are POSTed unchanged (RFC 8484).
"""

from __future__ import annotations

import time

import dns.exception
import dns.flags
import dns.message
import dns.rdatatype
import httpx

from backend.config import Settings, get_settings

DOH_MEDIA_TYPE = "application/dns-message"
MIN_DNS_MESSAGE_BYTES = 12
HEALTH_CHECK_NAME = "example.com."


class UpstreamError(Exception):
    """Base class for upstream forwarding errors (mapped to DNS SERVFAIL)."""

    reason_code = "UPSTREAM_FAILURE"


class UpstreamTimeoutError(UpstreamError):
    reason_code = "UPSTREAM_TIMEOUT"


class UpstreamFailureError(UpstreamError):
    reason_code = "UPSTREAM_FAILURE"


class UpstreamInvalidResponseError(UpstreamError):
    reason_code = "UPSTREAM_INVALID_RESPONSE"


class UpstreamDoHClient:
    """Persistent, bounded HTTP/DoH client for the configured upstream resolver."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        settings = settings or get_settings()
        self._url = settings.UPSTREAM_DOH_URL
        self._max_response_bytes = settings.MAX_UPSTREAM_RESPONSE_BYTES
        self._timeout = settings.UPSTREAM_TIMEOUT_SECONDS
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(self._timeout),
            limits=httpx.Limits(max_connections=20, max_keepalive_connections=10),
            follow_redirects=False,
            transport=transport,
            headers={"Accept": DOH_MEDIA_TYPE},
        )

    @property
    def url(self) -> str:
        return self._url

    @property
    def is_closed(self) -> bool:
        return self._client.is_closed

    async def forward(self, wire: bytes) -> tuple[dns.message.Message, bytes, float]:
        """POST ``wire`` upstream and return ``(response, response_wire, latency_ms)``."""
        if not isinstance(wire, (bytes, bytearray)) or len(wire) < MIN_DNS_MESSAGE_BYTES:
            raise ValueError("wire must be a DNS message of at least 12 bytes")
        wire = bytes(wire)

        started = time.perf_counter()
        try:
            async with self._client.stream(
                "POST",
                self._url,
                content=wire,
                headers={"Content-Type": DOH_MEDIA_TYPE, "Accept": DOH_MEDIA_TYPE},
            ) as http_response:
                body = await self._read_validated_body(http_response)
        except httpx.TimeoutException as exc:
            raise UpstreamTimeoutError("upstream DoH request timed out") from exc
        except httpx.HTTPError as exc:
            raise UpstreamFailureError(f"upstream DoH transport error: {type(exc).__name__}") from exc
        latency_ms = (time.perf_counter() - started) * 1000.0

        message = self._parse_response(body, wire)
        return message, body, latency_ms

    async def _read_validated_body(self, http_response: httpx.Response) -> bytes:
        if http_response.status_code != 200:
            raise UpstreamFailureError(f"upstream returned HTTP {http_response.status_code}")

        content_type = http_response.headers.get("content-type", "")
        media_type = content_type.split(";", 1)[0].strip().lower()
        if media_type != DOH_MEDIA_TYPE:
            raise UpstreamInvalidResponseError(
                f"unexpected upstream content type: {media_type or '<missing>'}"
            )

        declared = http_response.headers.get("content-length")
        if declared is not None:
            try:
                if int(declared) > self._max_response_bytes:
                    raise UpstreamInvalidResponseError("upstream response exceeds size limit")
            except ValueError as exc:
                raise UpstreamInvalidResponseError("invalid upstream content-length") from exc

        chunks: list[bytes] = []
        total = 0
        async for chunk in http_response.aiter_bytes():
            total += len(chunk)
            if total > self._max_response_bytes:
                raise UpstreamInvalidResponseError("upstream response exceeds size limit")
            chunks.append(chunk)
        body = b"".join(chunks)

        if len(body) < MIN_DNS_MESSAGE_BYTES:
            raise UpstreamInvalidResponseError("upstream response shorter than DNS header")
        return body

    @staticmethod
    def _parse_response(body: bytes, query_wire: bytes) -> dns.message.Message:
        try:
            message = dns.message.from_wire(body, ignore_trailing=False)
        except dns.exception.DNSException as exc:
            raise UpstreamInvalidResponseError("malformed upstream DNS message") from exc
        except Exception as exc:  # defensive
            raise UpstreamInvalidResponseError("malformed upstream DNS message") from exc

        if not message.flags & dns.flags.QR:
            raise UpstreamInvalidResponseError("upstream payload is not a DNS response")
        if message.id != int.from_bytes(query_wire[:2], "big"):
            raise UpstreamInvalidResponseError("upstream response ID does not match query")
        try:
            query = dns.message.from_wire(query_wire, ignore_trailing=False)
        except dns.exception.DNSException:
            query = None
        if query is not None and query.question and message.question != query.question:
            raise UpstreamInvalidResponseError("upstream question does not match query")
        return message

    async def check_health(self) -> tuple[bool, float | None, str | None]:
        """Probe upstream reachability with ``example.com. A``; never raises."""
        probe = dns.message.make_query(HEALTH_CHECK_NAME, dns.rdatatype.A)
        try:
            _, _, latency_ms = await self.forward(probe.to_wire())
        except UpstreamError as exc:
            return False, None, f"{exc.reason_code}: {exc}"
        except Exception as exc:  # pragma: no cover - defensive
            return False, None, f"UPSTREAM_FAILURE: {type(exc).__name__}"
        return True, round(latency_ms, 2), None

    async def close(self) -> None:
        await self._client.aclose()

    async def __aenter__(self) -> "UpstreamDoHClient":
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.close()
