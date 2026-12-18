"""End-to-end SINKMESH health and DoH sinkhole smoke test CLI (Phase 5)."""

from __future__ import annotations

import argparse
import asyncio
from collections.abc import Sequence
from dataclasses import dataclass

import httpx

try:
    from scripts.doh_client import DoHTransportError, send_doh_query
except ImportError:  # pragma: no cover - direct `python scripts/smoke_test.py` invocation
    from doh_client import DoHTransportError, send_doh_query  # type: ignore[no-redef]


@dataclass(frozen=True, slots=True)
class SmokeStepResult:
    """Outcome of a single smoke verification check."""

    name: str
    passed: bool
    detail: str


async def run_smoke_checks(
    base_url: str,
    token: str,
    *,
    timeout: float = 5.0,
    client: httpx.AsyncClient | None = None,
) -> list[SmokeStepResult]:
    """Run health, allow, sinkhole A/AAAA, and cache-repeat checks against SINKMESH."""
    root = base_url.rstrip("/")
    health_url = f"{root}/api/v1/health"
    doh_url = f"{root}/doh/{token}/dns-query"

    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=timeout)
    results: list[SmokeStepResult] = []
    try:
        # 1. Health endpoint
        try:
            resp = await http.get(health_url)
            payload = resp.json() if resp.status_code == 200 else {}
            ok = resp.status_code == 200 and payload.get("service") == "sinkmesh" and payload.get("status") == "ok"
            detail = f"HTTP {resp.status_code}, status={payload.get('status')!r}"
            results.append(SmokeStepResult("health (/api/v1/health)", ok, detail))
        except Exception as exc:  # noqa: BLE001
            results.append(SmokeStepResult("health (/api/v1/health)", False, str(exc)))

        # 2. Allowed A lookup (example.com.)
        try:
            res = await send_doh_query(doh_url, "example.com.", "A", client=http)
            ok = res.rcode == "NOERROR" and "0.0.0.0" not in res.answers
            detail = f"rcode={res.rcode}, answers={res.answers}, {res.latency_ms:.2f}ms"
            results.append(SmokeStepResult("allowed lookup (example.com. A)", ok, detail))
        except DoHTransportError as exc:
            results.append(SmokeStepResult("allowed lookup (example.com. A)", False, str(exc)))

        # 3. Blocked A lookup (ads.lab.test. -> 0.0.0.0)
        try:
            res = await send_doh_query(doh_url, "ads.lab.test.", "A", client=http)
            ok = res.rcode == "NOERROR" and "0.0.0.0" in res.answers
            detail = f"rcode={res.rcode}, answers={res.answers}, {res.latency_ms:.2f}ms"
            results.append(SmokeStepResult("blocked A lookup (ads.lab.test.)", ok, detail))
        except DoHTransportError as exc:
            results.append(SmokeStepResult("blocked A lookup (ads.lab.test.)", False, str(exc)))

        # 4. Blocked AAAA lookup (ads.lab.test. -> ::)
        try:
            res = await send_doh_query(doh_url, "ads.lab.test.", "AAAA", client=http)
            ok = res.rcode == "NOERROR" and "::" in res.answers
            detail = f"rcode={res.rcode}, answers={res.answers}, {res.latency_ms:.2f}ms"
            results.append(SmokeStepResult("blocked AAAA lookup (ads.lab.test.)", ok, detail))
        except DoHTransportError as exc:
            results.append(SmokeStepResult("blocked AAAA lookup (ads.lab.test.)", False, str(exc)))

        # 5. Repeated allowed A lookup (example.com.)
        try:
            res = await send_doh_query(doh_url, "example.com.", "A", client=http)
            ok = res.rcode == "NOERROR" and "0.0.0.0" not in res.answers
            detail = f"rcode={res.rcode}, answers={res.answers}, {res.latency_ms:.2f}ms"
            results.append(SmokeStepResult("repeated allowed lookup (example.com. A)", ok, detail))
        except DoHTransportError as exc:
            results.append(
                SmokeStepResult("repeated allowed lookup (example.com. A)", False, str(exc))
            )
    finally:
        if owns_client:
            await http.aclose()

    return results


def format_smoke_summary(results: Sequence[SmokeStepResult]) -> str:
    passed = sum(1 for r in results if r.passed)
    lines = ["SINKMESH Smoke Test Summary", "-" * 27]
    for item in results:
        badge = "PASS" if item.passed else "FAIL"
        lines.append(f"[{badge}] {item.name} -> {item.detail}")
    lines.append(f"Result: {passed}/{len(results)} checks passed")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run SINKMESH DoH smoke checks.")
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8000",
        help="Base SINKMESH URL (default: http://127.0.0.1:8000)",
    )
    parser.add_argument("--token", required=True, help="Enrolled client DoH token")
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Per-request timeout in seconds (default: 5.0)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    results = asyncio.run(
        run_smoke_checks(args.base_url, args.token, timeout=args.timeout)
    )
    print(format_smoke_summary(results))
    return 0 if all(r.passed for r in results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
