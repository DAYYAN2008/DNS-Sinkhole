"""Synthetic RFC 8484 DoH traffic generator (Phase 5).

Always emits real DNS wire queries over DoH; never writes directly to SQLite.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
from collections.abc import Sequence
from dataclasses import asdict, dataclass
import json
import math
import statistics
import time

import dns.message
import dns.rcode
import dns.rdatatype
import httpx

from backend.simulation.profiles import VALID_PROFILES, PlannedQuery, generate_query_plan

DOH_MEDIA_TYPE = "application/dns-message"


def encode_rfc8484_dns_param(wire: bytes) -> str:
    """Return unpadded base64url encoding of DNS wire bytes for RFC 8484 GET."""
    return base64.urlsafe_b64encode(wire).rstrip(b"=").decode("ascii")


def build_wire_query(planned: PlannedQuery, *, method: str = "POST") -> bytes:
    """Build a standard DNS wire query for ``planned``."""
    rdtype = dns.rdatatype.from_text(planned.qtype.upper())
    msg = dns.message.make_query(planned.qname, rdtype)
    if method.upper() == "GET":
        msg.id = 0
    return msg.to_wire()


def is_sinkholed_response(message: dns.message.Message) -> bool:
    """Return ``True`` if ``message`` resolves to ``0.0.0.0`` (A) or ``::`` (AAAA)."""
    for rrset in message.answer:
        if rrset.rdtype == dns.rdatatype.A:
            for rdata in rrset:
                if rdata.to_text() == "0.0.0.0":
                    return True
        elif rrset.rdtype == dns.rdatatype.AAAA:
            for rdata in rrset:
                if rdata.to_text() == "::":
                    return True
    return False


def _compute_percentiles(latencies_ms: Sequence[float]) -> tuple[float, float]:
    if not latencies_ms:
        return 0.0, 0.0
    ordered = sorted(latencies_ms)
    median_val = float(statistics.median(ordered))
    p95_idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return round(median_val, 3), round(float(ordered[p95_idx]), 3)


@dataclass(frozen=True, slots=True)
class TrafficRunSummary:
    """Structured telemetry from a synthetic DoH simulation run."""

    profile: str
    sent: int
    succeeded: int
    failed: int
    rcodes: dict[str, int]
    sinkholed_count: int
    latencies_ms: list[float]
    median_ms: float
    p95_ms: float

    def to_dict(self) -> dict:
        return asdict(self)


class SyntheticTrafficGenerator:
    """Sends deterministic synthetic DNS wire traffic to a DoH endpoint."""

    def __init__(
        self,
        endpoint: str,
        profile: str = "normal",
        count: int | None = None,
        qps: float = 25.0,
        seed: int = 42,
        method: str = "POST",
        timeout: float = 5.0,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        if not endpoint or not endpoint.strip():
            raise ValueError("endpoint URL must be non-empty")
        normalized_method = method.strip().upper()
        if normalized_method not in ("POST", "GET"):
            raise ValueError(f"Invalid DoH method {method!r}; expected 'POST' or 'GET'")
        if qps <= 0:
            raise ValueError("qps must be > 0")

        self.endpoint = endpoint.strip()
        self.profile = profile.strip().lower()
        if self.profile not in VALID_PROFILES:
            raise ValueError(
                f"Unknown profile {profile!r}; expected one of {', '.join(VALID_PROFILES)}"
            )
        self.count = count
        self.qps = float(qps)
        self.seed = int(seed)
        self.method = normalized_method
        self.timeout = float(timeout)
        self._external_client = client

    async def _send_one(self, http: httpx.AsyncClient, planned: PlannedQuery) -> tuple[bool, str | None, bool, float]:
        wire = build_wire_query(planned, method=self.method)
        started = time.perf_counter()
        try:
            if self.method == "POST":
                response = await http.post(
                    self.endpoint,
                    content=wire,
                    headers={
                        "content-type": DOH_MEDIA_TYPE,
                        "accept": DOH_MEDIA_TYPE,
                    },
                )
            else:
                sep = "&" if "?" in self.endpoint else "?"
                url = f"{self.endpoint}{sep}dns={encode_rfc8484_dns_param(wire)}"
                response = await http.get(url, headers={"accept": DOH_MEDIA_TYPE})
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            if response.status_code != 200:
                return False, None, False, elapsed_ms
            reply = dns.message.from_wire(response.content)
            rcode_text = dns.rcode.to_text(reply.rcode())
            return True, rcode_text, is_sinkholed_response(reply), elapsed_ms
        except Exception:  # noqa: BLE001 - count HTTP/wire failures cleanly in summary
            elapsed_ms = (time.perf_counter() - started) * 1000.0
            return False, None, False, elapsed_ms

    async def run(self) -> TrafficRunSummary:
        """Execute the configured query plan over DoH and return run metrics."""
        plan = generate_query_plan(self.profile, count=self.count, seed=self.seed)
        interval = 1.0 / self.qps

        sent = 0
        succeeded = 0
        failed = 0
        rcodes: dict[str, int] = {}
        sinkholed_count = 0
        latencies_ms: list[float] = []

        owns_client = self._external_client is None
        http = self._external_client or httpx.AsyncClient(timeout=self.timeout)
        try:
            for idx, planned in enumerate(plan):
                step_started = time.perf_counter()
                ok, rcode_text, sinkholed, latency_ms = await self._send_one(http, planned)
                sent += 1
                latencies_ms.append(round(latency_ms, 3))
                if ok and rcode_text is not None:
                    succeeded += 1
                    rcodes[rcode_text] = rcodes.get(rcode_text, 0) + 1
                    if sinkholed:
                        sinkholed_count += 1
                else:
                    failed += 1

                if idx + 1 < len(plan):
                    remaining = interval - (time.perf_counter() - step_started)
                    if remaining > 0.0005:
                        await asyncio.sleep(remaining)
        finally:
            if owns_client:
                await http.aclose()

        median_ms, p95_ms = _compute_percentiles(latencies_ms)
        return TrafficRunSummary(
            profile=self.profile,
            sent=sent,
            succeeded=succeeded,
            failed=failed,
            rcodes=rcodes,
            sinkholed_count=sinkholed_count,
            latencies_ms=latencies_ms,
            median_ms=median_ms,
            p95_ms=p95_ms,
        )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run SINKMESH synthetic RFC 8484 DoH traffic profiles."
    )
    parser.add_argument("--endpoint", required=True, help="Full DoH endpoint URL (/doh/<token>/dns-query)")
    parser.add_argument("--profile", choices=VALID_PROFILES, default="normal", help="Traffic profile name")
    parser.add_argument("--count", type=int, default=None, help="Total queries to send (default depends on profile)")
    parser.add_argument("--qps", type=float, default=25.0, help="Target queries per second")
    parser.add_argument("--seed", type=int, default=42, help="Deterministic RNG seed")
    parser.add_argument("--method", choices=("POST", "GET"), default="POST", help="RFC 8484 HTTP method")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    generator = SyntheticTrafficGenerator(
        endpoint=args.endpoint,
        profile=args.profile,
        count=args.count,
        qps=args.qps,
        seed=args.seed,
        method=args.method,
    )
    summary = asyncio.run(generator.run())
    print(json.dumps(summary.to_dict(), indent=2))
    return 0 if summary.failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
