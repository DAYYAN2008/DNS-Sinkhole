"""Tests for sinkhole and SERVFAIL response construction."""

from __future__ import annotations

import ipaddress

import dns.flags
import dns.message
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import pytest

from backend.dns_engine.parser import parse_dns_query
from backend.dns_engine.response_builder import (
    build_servfail_response,
    build_sinkhole_response,
)
from backend.tests.helpers import FIXED_QUERY_ID, make_query


def roundtrip(response: dns.message.Message) -> dns.message.Message:
    """Serialize and re-parse to verify the wire form, not just the object."""
    return dns.message.from_wire(response.to_wire())


def assert_common_flags(response: dns.message.Message, query: dns.message.Message) -> None:
    assert response.id == query.id == FIXED_QUERY_ID
    assert response.flags & dns.flags.QR, "QR must be set"
    assert response.flags & dns.flags.RA, "RA must be set"
    assert not response.flags & dns.flags.AA, "AA must be clear"
    assert not response.flags & dns.flags.AD, "AD must be clear"
    assert bool(response.flags & dns.flags.RD) == bool(query.flags & dns.flags.RD)
    assert response.question == query.question


class TestSinkholeAddressAnswers:
    def test_a_returns_null_ipv4(self):
        query = make_query("ads.lab.test.", "A")
        response = roundtrip(build_sinkhole_response(query))
        assert_common_flags(response, query)
        assert response.rcode() == dns.rcode.NOERROR
        assert len(response.answer) == 1
        rrset = response.answer[0]
        assert rrset.rdtype == dns.rdatatype.A
        assert rrset.rdclass == dns.rdataclass.IN
        assert rrset.name == query.question[0].name
        assert rrset.ttl == 60
        assert [r.address for r in rrset] == ["0.0.0.0"]

    def test_aaaa_returns_unspecified_ipv6(self):
        query = make_query("ads.lab.test.", "AAAA")
        response = roundtrip(build_sinkhole_response(query))
        assert_common_flags(response, query)
        assert response.rcode() == dns.rcode.NOERROR
        assert len(response.answer) == 1
        rrset = response.answer[0]
        assert rrset.rdtype == dns.rdatatype.AAAA
        assert rrset.name == query.question[0].name
        assert ipaddress.IPv6Address(rrset[0].address) == ipaddress.IPv6Address("::")
        assert len(rrset) == 1

    def test_custom_ttl(self):
        query = make_query("ads.lab.test.", "A")
        response = roundtrip(build_sinkhole_response(query, ttl=17))
        assert response.answer[0].ttl == 17

    def test_negative_ttl_rejected(self):
        with pytest.raises(ValueError):
            build_sinkhole_response(make_query(), ttl=-1)

    def test_owner_preserves_original_case(self):
        query = make_query("Tracker.LAB.test.", "A")
        response = roundtrip(build_sinkhole_response(query))
        # Owner is the exact original QNAME (DNS 0x20 case preserved).
        assert response.answer[0].name.to_text() == "Tracker.LAB.test."
        assert response.question[0].name.to_text() == "Tracker.LAB.test."

    def test_accepts_parsed_query(self):
        query = make_query("ads.lab.test.", "AAAA")
        parsed = parse_dns_query(query.to_wire())
        response = roundtrip(build_sinkhole_response(parsed))
        assert_common_flags(response, parsed.message)
        assert response.answer[0].rdtype == dns.rdatatype.AAAA

    def test_ad_flag_cleared_even_if_query_requested_it(self):
        query = make_query("ads.lab.test.", "A", want_dnssec=True)
        query.flags |= dns.flags.AD | dns.flags.CD
        response = roundtrip(build_sinkhole_response(query))
        assert not response.flags & dns.flags.AD
        assert response.flags & dns.flags.CD  # CD echoed by make_response
        assert response.edns >= 0  # EDNS presence preserved


class TestSinkholeNoData:
    @pytest.mark.parametrize("rdtype", ["TXT", "MX", "SRV", "HTTPS", "SVCB", "CNAME", "NS"])
    def test_non_address_types_are_nodata(self, rdtype):
        query = make_query("tracker.lab.test.", rdtype)
        response = roundtrip(build_sinkhole_response(query))
        assert_common_flags(response, query)
        assert response.rcode() == dns.rcode.NOERROR
        assert response.answer == []
        assert response.authority == []

    def test_non_in_class_address_query_is_nodata(self):
        query = dns.message.make_query("ads.lab.test.", dns.rdatatype.A, dns.rdataclass.CH)
        query.id = FIXED_QUERY_ID
        response = roundtrip(build_sinkhole_response(query))
        assert response.rcode() == dns.rcode.NOERROR
        assert response.answer == []


class TestStrictNxdomain:
    @pytest.mark.parametrize("rdtype", ["A", "AAAA", "TXT", "MX"])
    def test_strict_mode_nxdomain_empty_answer(self, rdtype):
        query = make_query("malware.lab.test.", rdtype)
        response = roundtrip(build_sinkhole_response(query, strict_nxdomain=True))
        assert_common_flags(response, query)
        assert response.rcode() == dns.rcode.NXDOMAIN
        assert response.answer == []


class TestServfail:
    @pytest.mark.parametrize("rdtype", ["A", "AAAA", "TXT"])
    def test_servfail(self, rdtype):
        query = make_query("allowed.example.test.", rdtype)
        response = roundtrip(build_servfail_response(query))
        assert_common_flags(response, query)
        assert response.rcode() == dns.rcode.SERVFAIL
        assert response.answer == []

    def test_servfail_from_parsed_query_with_ad(self):
        query = make_query("allowed.example.test.", "A")
        query.flags |= dns.flags.AD
        parsed = parse_dns_query(query.to_wire())
        response = roundtrip(build_servfail_response(parsed))
        assert response.rcode() == dns.rcode.SERVFAIL
        assert not response.flags & dns.flags.AD
        assert not response.flags & dns.flags.AA

    def test_requires_single_question(self):
        with pytest.raises(ValueError):
            build_servfail_response(dns.message.Message())

    def test_rejects_wrong_type(self):
        with pytest.raises(TypeError):
            build_servfail_response(b"not a message")  # type: ignore[arg-type]
