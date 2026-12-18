"""DNS wire parsing and RFC 8484 GET decoding (Spec Sections 5.2, 5.3, 7.3)."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.opcode
import dns.rdataclass
import dns.rdatatype

MIN_DNS_MESSAGE_BYTES = 12  # DNS header length
DEFAULT_MAX_QUERY_BYTES = 4096
MAX_GET_PARAMETER_CHARS = 6000
_BASE64URL_RE = re.compile(r"[A-Za-z0-9_-]+={0,2}")

# EDNS options we understand and tolerate without altering caching semantics.
# Anything else (notably ECS / client-subnet) is flagged as unsupported.
_SUPPORTED_EDNS_OPTIONS: frozenset[int] = frozenset(
    {
        int(dns.edns.OptionType.COOKIE),
        int(dns.edns.OptionType.PADDING),
        int(dns.edns.OptionType.KEEPALIVE),
    }
)


# ---------------------------------------------------------------------------
# Exceptions (mapped to HTTP 400 by the DoH layer in Phase 2)
# ---------------------------------------------------------------------------
class DNSParseError(ValueError):
    """Base class for all inbound DNS/DoH validation errors."""


class InvalidDoHParameterError(DNSParseError):
    """The GET ``dns`` parameter is missing, oversized or not valid base64url."""


class InvalidDNSMessageSizeError(DNSParseError):
    """The DNS wire message is shorter than a header or exceeds the cap."""


class MalformedDNSMessageError(DNSParseError):
    """The bytes could not be parsed as a DNS message."""


class UnsupportedDNSQueryError(DNSParseError):
    """Valid DNS, but outside the supported envelope (opcode/question count)."""


# ---------------------------------------------------------------------------
# Result type
# ---------------------------------------------------------------------------
@dataclass(frozen=True, slots=True)
class ParsedDNSQuery:
    message: dns.message.Message
    name: dns.name.Name
    qname: str
    qtype: dns.rdatatype.RdataType
    qclass: dns.rdataclass.RdataClass
    dnssec_ok: bool
    checking_disabled: bool
    has_unsupported_edns_options: bool

    @property
    def qtype_text(self) -> str:
        return dns.rdatatype.to_text(self.qtype)

    @property
    def qclass_text(self) -> str:
        return dns.rdataclass.to_text(self.qclass)


# ---------------------------------------------------------------------------
# RFC 8484 GET decoding
# ---------------------------------------------------------------------------
def decode_doh_get_parameter(value: str) -> bytes:
    """Decode the RFC 8484 ``dns`` GET parameter (base64url, padding optional)."""
    if not isinstance(value, str) or not value or len(value) > MAX_GET_PARAMETER_CHARS:
        raise InvalidDoHParameterError("missing or oversized dns parameter")
    # base64.b64decode(altchars=...) silently keeps accepting the standard
    # '+' and '/' characters, so enforce the strict URL-safe alphabet first.
    if not _BASE64URL_RE.fullmatch(value):
        raise InvalidDoHParameterError("invalid base64url alphabet")
    if "=" in value:
        # RFC 8484 Section 4.1: padding characters MUST NOT be used, but we
        # tolerate correctly placed trailing padding for robustness.
        stripped = value.rstrip("=")
        if "=" in stripped or len(value) % 4 != 0:
            raise InvalidDoHParameterError("invalid base64url padding")
        value = stripped
    if len(value) % 4 == 1:
        raise InvalidDoHParameterError("invalid base64url length")
    padded = value + ("=" * (-len(value) % 4))
    try:
        return base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise InvalidDoHParameterError("invalid base64url dns parameter") from exc


# ---------------------------------------------------------------------------
# Name normalization
# ---------------------------------------------------------------------------
def normalize_domain(name: str | dns.name.Name) -> dns.name.Name:
    """Return a canonical absolute, lowercase ``dns.name.Name``.

    Text input is interpreted with IDNA 2008 (via the ``idna`` package) so
    Unicode names map to the same A-label form that arrives on the wire.
    """
    if isinstance(name, dns.name.Name):
        parsed = name
    else:
        text = name.strip()
        if not text:
            raise ValueError("empty domain name")
        try:
            if text.isascii():
                parsed = dns.name.from_text(text)
            else:
                parsed = dns.name.from_unicode(text, idna_codec=dns.name.IDNA_2008)
        except (dns.exception.DNSException, UnicodeError) as exc:
            raise ValueError(f"invalid domain name: {name!r}") from exc
    if not parsed.is_absolute():
        parsed = parsed.concatenate(dns.name.root)
    return parsed.canonicalize()


def name_to_text(name: dns.name.Name) -> str:
    """Canonical textual form with trailing dot (e.g. ``ads.lab.test.``)."""
    return normalize_domain(name).to_text(omit_final_dot=False)


# ---------------------------------------------------------------------------
# Wire parsing
# ---------------------------------------------------------------------------
def parse_dns_query(wire: bytes, max_bytes: int = DEFAULT_MAX_QUERY_BYTES) -> ParsedDNSQuery:
    """Parse and validate an inbound DNS query message."""
    if not isinstance(wire, (bytes, bytearray, memoryview)):
        raise MalformedDNSMessageError("DNS message must be bytes")
    wire = bytes(wire)
    if not MIN_DNS_MESSAGE_BYTES <= len(wire) <= max_bytes:
        raise InvalidDNSMessageSizeError(
            f"invalid DNS message size: {len(wire)} bytes "
            f"(allowed {MIN_DNS_MESSAGE_BYTES}-{max_bytes})"
        )

    try:
        message = dns.message.from_wire(wire, ignore_trailing=False)
    except dns.exception.DNSException as exc:
        raise MalformedDNSMessageError("malformed DNS message") from exc
    except Exception as exc:  # defensive: never leak parser internals
        raise MalformedDNSMessageError("malformed DNS message") from exc

    if message.flags & dns.flags.QR:
        raise UnsupportedDNSQueryError("message is a response, not a query")
    if message.opcode() != dns.opcode.QUERY:
        raise UnsupportedDNSQueryError(
            f"unsupported opcode: {dns.opcode.to_text(message.opcode())}"
        )
    if len(message.question) != 1:
        raise UnsupportedDNSQueryError(
            f"exactly one question required, got {len(message.question)}"
        )

    question = message.question[0]
    canonical = normalize_domain(question.name)

    options = message.options if message.edns >= 0 else []
    has_unsupported = any(int(opt.otype) not in _SUPPORTED_EDNS_OPTIONS for opt in options)

    return ParsedDNSQuery(
        message=message,
        name=canonical,
        qname=canonical.to_text(omit_final_dot=False),
        qtype=dns.rdatatype.RdataType.make(question.rdtype),
        qclass=dns.rdataclass.RdataClass.make(question.rdclass),
        dnssec_ok=bool(message.ednsflags & dns.flags.DO),
        checking_disabled=bool(message.flags & dns.flags.CD),
        has_unsupported_edns_options=has_unsupported,
    )
