"""Tests for RFC 8484 GET decoding, name normalization and DNS wire parsing."""

from __future__ import annotations

import base64

import dns.edns
import dns.flags
import dns.message
import dns.name
import dns.rdataclass
import dns.rdatatype
import dns.update
import pytest

from backend.dns_engine.parser import (
    DNSParseError,
    InvalidDNSMessageSizeError,
    InvalidDoHParameterError,
    MalformedDNSMessageError,
    ParsedDNSQuery,
    UnsupportedDNSQueryError,
    decode_doh_get_parameter,
    normalize_domain,
    parse_dns_query,
)
from backend.tests.helpers import make_query


def b64url(data: bytes, *, pad: bool = False) -> str:
    encoded = base64.urlsafe_b64encode(data).decode("ascii")
    return encoded if pad else encoded.rstrip("=")


# ---------------------------------------------------------------------------
# decode_doh_get_parameter
# ---------------------------------------------------------------------------
class TestDecodeDoHGetParameter:
    def test_valid_unpadded_dns_query_roundtrip(self):
        wire = make_query("www.example.test.", "A").to_wire()
        encoded = b64url(wire)
        assert "=" not in encoded
        assert decode_doh_get_parameter(encoded) == wire

    def test_rfc8484_example_query(self):
        # RFC 8484 Section 4.1.1 example: www.example.com A, ID 0.
        encoded = "AAABAAABAAAAAAAAA3d3dwdleGFtcGxlA2NvbQAAAQAB"
        wire = decode_doh_get_parameter(encoded)
        parsed = parse_dns_query(wire)
        assert parsed.qname == "www.example.com."
        assert parsed.qtype == dns.rdatatype.A

    @pytest.mark.parametrize("raw", [b"\xfb\xff", b"\xfb\xff\xfe\x01", b"\x00"])
    def test_padding_is_restored_and_urlsafe_chars_accepted(self, raw):
        unpadded = b64url(raw)
        padded = b64url(raw, pad=True)
        assert decode_doh_get_parameter(unpadded) == raw
        assert decode_doh_get_parameter(padded) == raw

    def test_urlsafe_alphabet_decodes(self):
        assert decode_doh_get_parameter("-_8") == b"\xfb\xff"

    @pytest.mark.parametrize("value", ["", None])
    def test_missing_parameter_rejected(self, value):
        with pytest.raises(InvalidDoHParameterError):
            decode_doh_get_parameter(value)  # type: ignore[arg-type]

    def test_oversized_parameter_rejected(self):
        with pytest.raises(InvalidDoHParameterError):
            decode_doh_get_parameter("A" * 6001)

    def test_max_size_parameter_accepted(self):
        assert decode_doh_get_parameter("A" * 6000) == b"\x00" * 4500

    @pytest.mark.parametrize(
        "value",
        [
            "+/8",  # standard base64 alphabet, not base64url
            "AAAA+AAA",
            "AAAA/AAA",
            "AA AA",
            "AA*A",
            "AAA\n",
            "äöü",
            "A",  # impossible length (4n+1)
            "AA=A",  # padding in the middle
            "AA===",  # excessive padding
            "AAA==",  # wrong padded length
        ],
    )
    def test_bad_alphabet_or_structure_rejected(self, value):
        with pytest.raises(InvalidDoHParameterError):
            decode_doh_get_parameter(value)

    def test_errors_share_common_base(self):
        assert issubclass(InvalidDoHParameterError, DNSParseError)
        assert issubclass(InvalidDoHParameterError, ValueError)


# ---------------------------------------------------------------------------
# normalize_domain
# ---------------------------------------------------------------------------
class TestNormalizeDomain:
    @pytest.mark.parametrize(
        "raw",
        ["Ads.Lab.TEST", "ads.lab.test.", "ADS.LAB.TEST.", "  ads.lab.test  "],
    )
    def test_canonical_lowercase_absolute(self, raw):
        name = normalize_domain(raw)
        assert isinstance(name, dns.name.Name)
        assert name.is_absolute()
        assert name.to_text() == "ads.lab.test."

    def test_name_object_is_canonicalized(self):
        name = normalize_domain(dns.name.from_text("MiXeD.Example.Test", origin=None))
        assert name.to_text() == "mixed.example.test."

    def test_idna_unicode_maps_to_alabel(self):
        assert normalize_domain("Bücher.Example.TEST").to_text() == "xn--bcher-kva.example.test."
        assert normalize_domain("xn--bcher-kva.example.test") == normalize_domain("bücher.example.test")

    @pytest.mark.parametrize("raw", ["", "   ", "a..b.test", "x" * 64 + ".test"])
    def test_invalid_names_rejected(self, raw):
        with pytest.raises(ValueError):
            normalize_domain(raw)


# ---------------------------------------------------------------------------
# parse_dns_query: valid queries
# ---------------------------------------------------------------------------
class TestParseValidQueries:
    @pytest.mark.parametrize("rdtype", ["A", "AAAA", "MX", "TXT", "HTTPS", "SRV"])
    def test_supported_types(self, rdtype):
        query = make_query("host.example.test.", rdtype)
        parsed = parse_dns_query(query.to_wire())
        assert isinstance(parsed, ParsedDNSQuery)
        assert parsed.qname == "host.example.test."
        assert parsed.name == dns.name.from_text("host.example.test.")
        assert parsed.qtype == dns.rdatatype.from_text(rdtype)
        assert parsed.qtype_text == rdtype
        assert parsed.qclass == dns.rdataclass.IN
        assert parsed.qclass_text == "IN"
        assert parsed.message.id == 0x1234
        assert parsed.dnssec_ok is False
        assert parsed.checking_disabled is False
        assert parsed.has_unsupported_edns_options is False

    def test_qname_canonical_lowercase_trailing_dot(self):
        parsed = parse_dns_query(make_query("WWW.Example.TEST", "A").to_wire())
        assert parsed.qname == "www.example.test."
        assert parsed.name.to_text() == "www.example.test."
        # Original message (and its 0x20 casing) is preserved untouched.
        assert parsed.message.question[0].name.to_text() == "WWW.Example.TEST."

    def test_accepts_bytearray_and_memoryview(self):
        wire = make_query().to_wire()
        assert parse_dns_query(bytearray(wire)).qname == "www.example.test."
        assert parse_dns_query(memoryview(wire)).qname == "www.example.test."

    def test_dnssec_ok_bit_extracted(self):
        query = make_query("secure.example.test.", "A", want_dnssec=True)
        parsed = parse_dns_query(query.to_wire())
        assert parsed.dnssec_ok is True
        assert parsed.checking_disabled is False

    def test_checking_disabled_bit_extracted(self):
        query = make_query("cd.example.test.", "A")
        query.flags |= dns.flags.CD
        parsed = parse_dns_query(query.to_wire())
        assert parsed.checking_disabled is True
        assert parsed.dnssec_ok is False

    def test_ecs_option_flagged_unsupported(self):
        ecs = dns.edns.ECSOption("192.0.2.0", 24)
        query = make_query("ecs.example.test.", "A", use_edns=0, options=[ecs])
        parsed = parse_dns_query(query.to_wire())
        assert parsed.has_unsupported_edns_options is True

    def test_padding_and_cookie_options_are_supported(self):
        cookie = dns.edns.GenericOption(dns.edns.OptionType.COOKIE, b"\x01" * 8)
        query = make_query("pad.example.test.", "A", use_edns=0, options=[cookie], pad=128)
        parsed = parse_dns_query(query.to_wire())
        assert parsed.has_unsupported_edns_options is False

    def test_edns_without_options(self):
        query = make_query("edns.example.test.", "AAAA", use_edns=0, payload=1232)
        parsed = parse_dns_query(query.to_wire())
        assert parsed.has_unsupported_edns_options is False
        assert parsed.dnssec_ok is False

    def test_all_flags_together(self):
        ecs = dns.edns.ECSOption("2001:db8::", 56)
        query = make_query("all.example.test.", "AAAA", want_dnssec=True, options=[ecs])
        query.flags |= dns.flags.CD
        parsed = parse_dns_query(query.to_wire())
        assert (parsed.dnssec_ok, parsed.checking_disabled, parsed.has_unsupported_edns_options) == (
            True,
            True,
            True,
        )


# ---------------------------------------------------------------------------
# parse_dns_query: rejection paths
# ---------------------------------------------------------------------------
class TestParseRejections:
    @pytest.mark.parametrize("size", [0, 1, 11])
    def test_too_short(self, size):
        with pytest.raises(InvalidDNSMessageSizeError):
            parse_dns_query(b"\x00" * size)

    def test_too_long_default_cap(self):
        with pytest.raises(InvalidDNSMessageSizeError):
            parse_dns_query(b"\x00" * 4097)

    def test_custom_max_bytes(self):
        wire = make_query().to_wire()
        with pytest.raises(InvalidDNSMessageSizeError):
            parse_dns_query(wire, max_bytes=len(wire) - 1)
        assert parse_dns_query(wire, max_bytes=len(wire)).qname == "www.example.test."

    def test_non_bytes_rejected(self):
        with pytest.raises(MalformedDNSMessageError):
            parse_dns_query("not bytes")  # type: ignore[arg-type]

    def test_header_claims_question_but_none_present(self):
        wire = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
        with pytest.raises(MalformedDNSMessageError):
            parse_dns_query(wire)

    def test_truncated_question(self):
        wire = make_query().to_wire()
        with pytest.raises(MalformedDNSMessageError):
            parse_dns_query(wire[:-3])

    def test_garbage_bytes(self):
        with pytest.raises(MalformedDNSMessageError):
            parse_dns_query(b"\xff" * 64)

    def test_trailing_junk_rejected(self):
        wire = make_query().to_wire() + b"\x00\x00junk"
        with pytest.raises(MalformedDNSMessageError):
            parse_dns_query(wire)

    def test_update_opcode_rejected(self):
        update = dns.update.UpdateMessage("lab.test.")
        update.add("host", 300, "A", "192.0.2.1")
        with pytest.raises(UnsupportedDNSQueryError):
            parse_dns_query(update.to_wire())

    def test_zero_questions_rejected(self):
        message = dns.message.Message(id=0x1234)
        wire = message.to_wire()
        assert len(wire) == 12
        with pytest.raises(UnsupportedDNSQueryError):
            parse_dns_query(wire)

    def test_two_questions_rejected(self):
        query = make_query("one.example.test.", "A")
        query.find_rrset(
            query.question,
            dns.name.from_text("two.example.test."),
            dns.rdataclass.IN,
            dns.rdatatype.A,
            create=True,
            force_unique=True,
        )
        assert len(query.question) == 2
        with pytest.raises(UnsupportedDNSQueryError):
            parse_dns_query(query.to_wire())

    def test_response_message_rejected(self):
        response = dns.message.make_response(make_query())
        with pytest.raises(UnsupportedDNSQueryError):
            parse_dns_query(response.to_wire())

    def test_all_errors_are_value_errors(self):
        for exc in (
            InvalidDoHParameterError,
            InvalidDNSMessageSizeError,
            MalformedDNSMessageError,
            UnsupportedDNSQueryError,
        ):
            assert issubclass(exc, DNSParseError)
