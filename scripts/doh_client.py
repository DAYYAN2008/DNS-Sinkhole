"""Standalone RFC 8484 DNS-over-HTTPS CLI client (Phase 5)."""

from __future__ import annotations

import argparse
import asyncio
import base64
from collections.abc import Sequence
from dataclasses import dataclass
import sys
import time

import dns.exception
import dns.message
import dns.rcode
import dns.rdatatype
import httpx

DOH_MEDIA_TYPE = "application/dns-message"


class DoHTransportError(RuntimeError):
    """Raised when an HTTP or DNS wire failure occurs during a DoH query."""


@dataclass(frozen=True, slots=True)
class DoHQueryResult:
    """Parsed outcome of a single RFC 8484 DoH request."""

    qname: str
    qtype: str
    rcode: str
    answers: list[str]
    answer_records: list[str]
    latency_ms: float
    status_code: int


def encode_dns_param(wire: bytes) -> str:
    """Return unpadded base64url DNS parameter string per RFC 8484."""
    return base64.urlsafe_b64encode(wire).rstrip(b"=").decode("ascii")


def build_doh_wire_query(name: str, qtype: str = "A", *, method: str = "POST") -> bytes:
    """Construct a binary DNS query message for ``name`` and ``qtype``."""
    try:
        rdtype = dns.rdatatype.from_text(qtype.strip().upper())
    except dns.rdatatype.UnknownRdatatype as exc:
        raise DoHTransportError(f"Unsupported DNS record type: {qtype!r}") from exc

    try:
        query = dns.message.make_query(name.strip(), rdtype)
    except dns.exception.DNSException as exc:
        raise DoHTransportError(f"Invalid query domain {name!r}: {exc}") from exc

    if method.strip().upper() == "GET":
        query.id = 0
    return query.to_wire()


async def send_doh_query(
    endpoint: str,
    name: str,
    qtype: str = "A",
    *,
    method: str = "POST",
    timeout: float = 5.0,
    client: httpx.AsyncClient | None = None,
) -> DoHQueryResult:
    """Send a wire DNS query over RFC 8484 DoH and parse the binary response."""
    normalized_method = method.strip().upper()
    if normalized_method not in ("POST", "GET"):
        raise DoHTransportError(f"Unsupported HTTP method {method!r}; expected POST or GET")
    if timeout <= 0:
        raise DoHTransportError("Timeout must be > 0")

    wire = build_doh_wire_query(name, qtype, method=normalized_method)
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=timeout)
    started = time.perf_counter()
    try:
        try:
            if normalized_method == "POST":
                response = await http.post(
                    endpoint,
                    content=wire,
                    headers={
                        "content-type": DOH_MEDIA_TYPE,
                        "accept": DOH_MEDIA_TYPE,
                    },
                )
            else:
                sep = "&" if "?" in endpoint else "?"
                url = f"{endpoint}{sep}dns={encode_dns_param(wire)}"
                response = await http.get(url, headers={"accept": DOH_MEDIA_TYPE})
        except httpx.HTTPError as exc:
            raise DoHTransportError(f"HTTP transport error querying {endpoint}: {exc}") from exc

        latency_ms = (time.perf_counter() - started) * 1000.0
        if response.status_code != 200:
            raise DoHTransportError(
                f"DoH endpoint returned HTTP {response.status_code}"
            )

        try:
            reply = dns.message.from_wire(response.content)
        except dns.exception.DNSException as exc:
            raise DoHTransportError(f"Malformed DNS wire response: {exc}") from exc

        if reply.question:
            q_rrset = reply.question[0]
            canonical_qname = q_rrset.name.to_text()
            canonical_qtype = dns.rdatatype.to_text(q_rrset.rdtype)
        else:
            canonical_qname = name.strip()
            canonical_qtype = qtype.strip().upper()

        answers: list[str] = []
        answer_records: list[str] = []
        for rrset in reply.answer:
            rr_type = dns.rdatatype.to_text(rrset.rdtype)
            for rdata in rrset:
                val = rdata.to_text()
                answers.append(val)
                answer_records.append(f"{rrset.name.to_text()} {rrset.ttl} IN {rr_type} {val}")

        return DoHQueryResult(
            qname=canonical_qname,
            qtype=canonical_qtype,
            rcode=dns.rcode.to_text(reply.rcode()),
            answers=answers,
            answer_records=answer_records,
            latency_ms=round(latency_ms, 3),
            status_code=response.status_code,
        )
    finally:
        if owns_client:
            await http.aclose()


def format_doh_result(result: DoHQueryResult) -> str:
    """Format a ``DoHQueryResult`` for human CLI output."""
    lines = [
        f"QNAME:   {result.qname}",
        f"QTYPE:   {result.qtype}",
        f"RCODE:   {result.rcode}",
        f"LATENCY: {result.latency_ms:.2f} ms",
    ]
    if result.answer_records:
        lines.append("ANSWERS:")
        for record in result.answer_records:
            lines.append(f"  - {record}")
    else:
        lines.append("ANSWERS: (none)")
    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Query a SINKMESH RFC 8484 DoH endpoint.")
    parser.add_argument("--endpoint", required=True, help="DoH endpoint URL")
    parser.add_argument("--name", required=True, help="Domain name to query")
    parser.add_argument("--type", dest="qtype", default="A", help="DNS record type (default: A)")
    parser.add_argument(
        "--method",
        choices=("POST", "GET"),
        default="POST",
        help="RFC 8484 HTTP method (default: POST)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=5.0,
        help="Request timeout in seconds (default: 5.0)",
    )
    return parser


async def _run_cli(
    args: argparse.Namespace,
    *,
    client: httpx.AsyncClient | None = None,
) -> int:
    try:
        result = await send_doh_query(
            endpoint=args.endpoint,
            name=args.name,
            qtype=args.qtype,
            method=args.method,
            timeout=args.timeout,
            client=client,
        )
    except DoHTransportError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    print(format_doh_result(result))
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    client: httpx.AsyncClient | None = None,
) -> int:
    args = _build_parser().parse_args(argv)
    return asyncio.run(_run_cli(args, client=client))


if __name__ == "__main__":
    raise SystemExit(main())
