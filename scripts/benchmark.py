"""SINKMESH RFC 8484 DoH latency & cache performance benchmark CLI (Phase 7).

Measures three sequential query classes using real DNS wire POST requests:
  1. Blocked synthetic (A -> 0.0.0.0 sinkhole)
  2. Cached positive (1 warm-up + N repeated allowed A lookups)
  3. Upstream fresh (N unique uncached A lookups)
"""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Sequence
import ctypes
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import platform
import re
import statistics
import time
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import dns.message
import dns.rcode
import dns.rdatatype
import httpx

DOH_MEDIA_TYPE = "application/dns-message"
_DOH_TOKEN_RE = re.compile(r"(/doh/)([^/?#\s]+)")


def redact_endpoint(url: str) -> str:
    """Redact any DoH client token segment or userinfo from ``url``."""
    redacted = _DOH_TOKEN_RE.sub(r"\1<redacted>", url.strip())
    try:
        parts = urlsplit(redacted)
        if parts.username or parts.password:
            host = parts.hostname or ""
            netloc = f"<redacted>@{host}"
            if parts.port:
                netloc = f"{netloc}:{parts.port}"
            redacted = urlunsplit((parts.scheme, netloc, parts.path, parts.query, parts.fragment))
    except ValueError:
        pass
    return redacted


def _extract_doh_token(endpoint: str) -> str | None:
    match = _DOH_TOKEN_RE.search(endpoint)
    return match.group(2) if match else None


def _sanitize_text(text: str, raw_endpoint: str) -> str:
    cleaned = _DOH_TOKEN_RE.sub(r"\1<redacted>", text)
    token = _extract_doh_token(raw_endpoint)
    if token and len(token) >= 4:
        cleaned = cleaned.replace(token, "<redacted>")
    return cleaned


def _detect_total_ram_bytes() -> int | None:
    """Best-effort host total physical RAM detection using stdlib only."""
    try:
        if os.name == "nt":
            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):  # type: ignore[attr-defined]
                return int(stat.ullTotalPhys)
        elif hasattr(os, "sysconf"):
            names = os.sysconf_names
            if "SC_PAGE_SIZE" in names and "SC_PHYS_PAGES" in names:
                page_size = int(os.sysconf("SC_PAGE_SIZE"))
                pages = int(os.sysconf("SC_PHYS_PAGES"))
                if page_size > 0 and pages > 0:
                    return page_size * pages
    except Exception:  # noqa: BLE001 - optional host metadata
        return None
    return None


def collect_host_metadata() -> dict[str, Any]:
    """Return host OS, Python runtime, CPU count, and physical RAM metadata."""
    ram_bytes = _detect_total_ram_bytes()
    ram_gb = round(ram_bytes / (1024**3), 2) if ram_bytes is not None else None
    return {
        "os": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "python_version": platform.python_version(),
        "cpu_count": os.cpu_count(),
        "total_ram_bytes": ram_bytes,
        "total_ram_gb": ram_gb,
    }


def _compute_latency_stats(latencies_ms: Sequence[float]) -> tuple[float, float, float]:
    if not latencies_ms:
        return 0.0, 0.0, 0.0
    ordered = sorted(latencies_ms)
    median_ms = float(statistics.median(ordered))
    p95_idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    p95_ms = float(ordered[p95_idx])
    max_ms = float(ordered[-1])
    return round(median_ms, 3), round(p95_ms, 3), round(max_ms, 3)


def _normalize_fqdn(domain: str) -> str:
    cleaned = domain.strip().rstrip(".")
    if not cleaned:
        raise ValueError("Domain name must be non-empty")
    return f"{cleaned}."


def build_upstream_domain_list(
    count: int,
    allowed_domain: str,
    upstream_domains: Sequence[str] | None = None,
) -> list[str]:
    """Return ``count`` distinct FQDNs that bypass positive cache entries."""
    base = _normalize_fqdn(allowed_domain)
    seeds: list[str] = []
    if upstream_domains:
        for raw in upstream_domains:
            for part in raw.split(","):
                item = part.strip()
                if item:
                    seeds.append(_normalize_fqdn(item))

    unique: list[str] = []
    seen: set[str] = set()
    for candidate in seeds:
        low = candidate.lower()
        if low not in seen:
            seen.add(low)
            unique.append(candidate)
            if len(unique) == count:
                return unique

    suffix_pool = seeds if seeds else [base]
    idx = 0
    while len(unique) < count:
        target = suffix_pool[idx % len(suffix_pool)]
        candidate = f"bench-{idx}.{target}"
        low = candidate.lower()
        idx += 1
        if low not in seen:
            seen.add(low)
            unique.append(candidate)
    return unique


def _extract_a_answers(reply: dns.message.Message) -> list[str]:
    answers: list[str] = []
    for rrset in reply.answer:
        if rrset.rdtype == dns.rdatatype.A:
            for rdata in rrset:
                answers.append(rdata.to_text())
    return answers


async def _post_wire_a_query(
    http: httpx.AsyncClient,
    endpoint: str,
    qname: str,
) -> tuple[int, dns.message.Message | None, float]:
    wire = dns.message.make_query(qname, dns.rdatatype.A).to_wire()
    started = time.perf_counter()
    try:
        response = await http.post(
            endpoint,
            content=wire,
            headers={
                "Content-Type": DOH_MEDIA_TYPE,
                "Accept": DOH_MEDIA_TYPE,
            },
        )
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        if response.status_code != 200:
            return response.status_code, None, elapsed_ms
        reply = dns.message.from_wire(response.content)
        return response.status_code, reply, elapsed_ms
    except Exception:  # noqa: BLE001 - counted cleanly as failed sample
        elapsed_ms = (time.perf_counter() - started) * 1000.0
        return 0, None, elapsed_ms


async def _fetch_health_cache_stats(
    http: httpx.AsyncClient,
    base_url: str,
    admin_token: str | None = None,
) -> dict[str, Any] | None:
    url = f"{base_url.rstrip('/')}/api/v1/health"
    headers: dict[str, str] = {}
    if admin_token:
        headers["Authorization"] = f"Bearer {admin_token}"
    try:
        resp = await http.get(url, headers=headers)
        if resp.status_code != 200:
            return None
        payload = resp.json()
        cache = payload.get("cache")
        return dict(cache) if isinstance(cache, dict) else None
    except Exception:  # noqa: BLE001
        return None


@dataclass(frozen=True, slots=True)
class BenchmarkClassResult:
    """Latency and reliability summary for one benchmark traffic class."""

    name: str
    label: str
    sent: int
    succeeded: int
    failed: int
    median_ms: float
    p95_ms: float
    max_ms: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class BenchmarkReport:
    """Full structured benchmark output across all three DoH resolution classes."""

    endpoint: str
    generated_at: str
    count_per_class: int
    allowed_domain: str
    blocked_domain: str
    warmup_succeeded: bool
    environment: dict[str, Any]
    classes: list[BenchmarkClassResult]
    cache_telemetry: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "endpoint": self.endpoint,
            "generated_at": self.generated_at,
            "count_per_class": self.count_per_class,
            "allowed_domain": self.allowed_domain,
            "blocked_domain": self.blocked_domain,
            "warmup_succeeded": self.warmup_succeeded,
            "environment": self.environment,
            "classes": [c.to_dict() for c in self.classes],
            "cache_telemetry": self.cache_telemetry,
        }


async def run_benchmark(
    endpoint: str,
    *,
    count: int = 100,
    allowed_domain: str = "example.com",
    blocked_domain: str = "ads.lab.test",
    upstream_domains: Sequence[str] | None = None,
    timeout: float = 5.0,
    base_url: str | None = None,
    admin_token: str | None = None,
    client: httpx.AsyncClient | None = None,
) -> BenchmarkReport:
    """Execute sequential blocked, cached, and fresh upstream DoH benchmark classes."""
    if not endpoint or not endpoint.strip():
        raise ValueError("endpoint must be non-empty")
    if count < 1:
        raise ValueError("count must be >= 1")
    if timeout <= 0:
        raise ValueError("timeout must be > 0")

    raw_endpoint = endpoint.strip()
    safe_endpoint = redact_endpoint(raw_endpoint)
    allowed_fqdn = _normalize_fqdn(allowed_domain)
    blocked_fqdn = _normalize_fqdn(blocked_domain)
    fresh_fqdns = build_upstream_domain_list(count, allowed_fqdn, upstream_domains)

    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=timeout)
    try:
        cache_before: dict[str, Any] | None = None
        if base_url:
            cache_before = await _fetch_health_cache_stats(http, base_url, admin_token)

        # 1. Blocked synthetic (A -> 0.0.0.0)
        blocked_latencies: list[float] = []
        blocked_ok = 0
        for _ in range(count):
            status_code, reply, lat_ms = await _post_wire_a_query(http, raw_endpoint, blocked_fqdn)
            if (
                status_code == 200
                and reply is not None
                and reply.rcode() == dns.rcode.NOERROR
                and "0.0.0.0" in _extract_a_answers(reply)
            ):
                blocked_ok += 1
                blocked_latencies.append(lat_ms)
        b_med, b_p95, b_max = _compute_latency_stats(blocked_latencies)
        blocked_res = BenchmarkClassResult(
            name="blocked_synthetic",
            label="Blocked synthetic (A)",
            sent=count,
            succeeded=blocked_ok,
            failed=count - blocked_ok,
            median_ms=b_med,
            p95_ms=b_p95,
            max_ms=b_max,
        )

        # 2. Cached (A): 1 warm-up query, then count repeated queries
        w_status, w_reply, _ = await _post_wire_a_query(http, raw_endpoint, allowed_fqdn)
        warmup_ok = (
            w_status == 200
            and w_reply is not None
            and w_reply.rcode() == dns.rcode.NOERROR
            and "0.0.0.0" not in _extract_a_answers(w_reply)
        )

        cached_latencies: list[float] = []
        cached_ok = 0
        for _ in range(count):
            status_code, reply, lat_ms = await _post_wire_a_query(http, raw_endpoint, allowed_fqdn)
            if (
                status_code == 200
                and reply is not None
                and reply.rcode() == dns.rcode.NOERROR
                and "0.0.0.0" not in _extract_a_answers(reply)
            ):
                cached_ok += 1
                cached_latencies.append(lat_ms)
        c_med, c_p95, c_max = _compute_latency_stats(cached_latencies)
        cached_res = BenchmarkClassResult(
            name="cached",
            label="Cached (A)",
            sent=count,
            succeeded=cached_ok,
            failed=count - cached_ok,
            median_ms=c_med,
            p95_ms=c_p95,
            max_ms=c_max,
        )

        # 3. Upstream fresh (A): count unique queries bypassing cache
        fresh_latencies: list[float] = []
        fresh_ok = 0
        for qname in fresh_fqdns:
            status_code, reply, lat_ms = await _post_wire_a_query(http, raw_endpoint, qname)
            if (
                status_code == 200
                and reply is not None
                and reply.rcode() in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN)
                and "0.0.0.0" not in _extract_a_answers(reply)
            ):
                fresh_ok += 1
                fresh_latencies.append(lat_ms)
        u_med, u_p95, u_max = _compute_latency_stats(fresh_latencies)
        fresh_res = BenchmarkClassResult(
            name="upstream_fresh",
            label="Upstream fresh (A)",
            sent=count,
            succeeded=fresh_ok,
            failed=count - fresh_ok,
            median_ms=u_med,
            p95_ms=u_p95,
            max_ms=u_max,
        )

        cache_telemetry: dict[str, Any] | None = None
        if base_url:
            cache_after = await _fetch_health_cache_stats(http, base_url, admin_token)
            if cache_before is not None and cache_after is not None:
                delta_hits = max(0, int(cache_after.get("hits", 0)) - int(cache_before.get("hits", 0)))
                delta_misses = max(
                    0, int(cache_after.get("misses", 0)) - int(cache_before.get("misses", 0))
                )
                delta_total = delta_hits + delta_misses
                measured_ratio = (
                    round(delta_hits / delta_total, 4)
                    if delta_total > 0
                    else round(float(cache_after.get("hit_ratio", 0.0)), 4)
                )
                cache_telemetry = {
                    "before": cache_before,
                    "after": cache_after,
                    "delta_hits": delta_hits,
                    "delta_misses": delta_misses,
                    "cache_hit_ratio": measured_ratio,
                }
    finally:
        if owns_client:
            await http.aclose()

    return BenchmarkReport(
        endpoint=safe_endpoint,
        generated_at=datetime.now(timezone.utc).isoformat(),
        count_per_class=count,
        allowed_domain=allowed_fqdn,
        blocked_domain=blocked_fqdn,
        warmup_succeeded=warmup_ok,
        environment=collect_host_metadata(),
        classes=[blocked_res, cached_res, fresh_res],
        cache_telemetry=cache_telemetry,
    )


def format_markdown_report(report: BenchmarkReport) -> str:
    """Render ``report`` as a clean Markdown summary table with host metadata."""
    env = report.environment
    ram_str = f"{env['total_ram_gb']} GB" if env.get("total_ram_gb") is not None else "N/A"
    lines = [
        "### SINKMESH DoH Performance Benchmark",
        "",
        f"- **Endpoint:** `{report.endpoint}`",
        f"- **Queries per class:** `{report.count_per_class}` "
        f"(allowed: `{report.allowed_domain}`, blocked: `{report.blocked_domain}`)",
        f"- **Host:** {env['os']} | Python {env['python_version']} | "
        f"CPUs: {env['cpu_count']} | RAM: {ram_str}",
        "",
        "| Class | Sent | Succeeded | Failed | Median (ms) | P95 (ms) | Max (ms) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for item in report.classes:
        lines.append(
            f"| {item.label} | {item.sent} | {item.succeeded} | {item.failed} | "
            f"{item.median_ms:.2f} | {item.p95_ms:.2f} | {item.max_ms:.2f} |"
        )
    if report.cache_telemetry is not None:
        ct = report.cache_telemetry
        lines.append("")
        lines.append(
            f"- **Measured Cache Hit Ratio:** `{ct['cache_hit_ratio']:.4f}` "
            f"(delta hits: `{ct['delta_hits']}`, delta misses: `{ct['delta_misses']}`)"
        )
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Benchmark SINKMESH RFC 8484 DoH latency across blocked, cached, and upstream classes."
    )
    parser.add_argument(
        "--endpoint",
        required=True,
        help="Full DoH endpoint URL (/doh/<token>/dns-query); token is always redacted in output",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=100,
        help="Number of timed queries per benchmark class (default: 100)",
    )
    parser.add_argument(
        "--allowed-domain",
        default="example.com",
        help="Allowed domain for cached and fresh upstream lookups (default: example.com)",
    )
    parser.add_argument(
        "--blocked-domain",
        default="ads.lab.test",
        help="Blocked domain for synthetic sinkhole lookups (default: ads.lab.test)",
    )
    parser.add_argument(
        "--upstream-domains",
        nargs="*",
        default=None,
        help="Optional domain list (space- or comma-separated) for fresh upstream cache-miss queries",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Per-request HTTP timeout in seconds (default: 5.0)",
    )
    parser.add_argument(
        "--base-url",
        default=None,
        help="Optional SINKMESH base URL (e.g. http://127.0.0.1:8000) to sample /api/v1/health cache stats",
    )
    parser.add_argument(
        "--admin-token",
        default=None,
        help="Optional admin bearer token when querying target instance endpoints",
    )
    parser.add_argument(
        "--json-out",
        default=None,
        help="Optional file path to write full JSON benchmark report (token redacted)",
    )
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    client: httpx.AsyncClient | None = None,
) -> int:
    args = _build_parser().parse_args(argv)
    try:
        report = asyncio.run(
            run_benchmark(
                args.endpoint,
                count=args.count,
                allowed_domain=args.allowed_domain,
                blocked_domain=args.blocked_domain,
                upstream_domains=args.upstream_domains,
                timeout=args.timeout,
                base_url=args.base_url,
                admin_token=args.admin_token,
                client=client,
            )
        )
    except Exception as exc:  # noqa: BLE001
        safe_msg = _sanitize_text(str(exc), args.endpoint)
        raise SystemExit(f"Benchmark error: {safe_msg}") from None

    print(format_markdown_report(report))
    if args.json_out:
        out_path = Path(args.json_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")

    return 0 if all(c.failed == 0 for c in report.classes) else 1


if __name__ == "__main__":
    raise SystemExit(main())
