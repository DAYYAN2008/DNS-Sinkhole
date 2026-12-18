"""Synthetic DNS response construction (Spec Sections 6.2-6.4).

Every response produced here:
  *   is derived from ``dns.message.make_response`` so the transaction ID,
    question section, RD flag and EDNS presence are preserved (CD is
    echoed explicitly);
  * sets ``RA`` (we offer recursion via upstream forwarding);
  * clears ``AA`` (we are not authoritative for public names);
  * clears ``AD`` (no DNSSEC validation is performed locally).
"""

from __future__ import annotations

import dns.flags
import dns.message
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from backend.dns_engine.parser import ParsedDNSQuery

DEFAULT_SINKHOLE_TTL = 60
SINKHOLE_IPV4 = "0.0.0.0"
SINKHOLE_IPV6 = "::"

QueryLike = dns.message.Message | ParsedDNSQuery


def _as_message(query: QueryLike) -> dns.message.Message:
    if isinstance(query, ParsedDNSQuery):
        return query.message
    if isinstance(query, dns.message.Message):
        return query
    raise TypeError("query must be a dns.message.Message or ParsedDNSQuery")


def _base_response(query: QueryLike) -> tuple[dns.message.Message, dns.message.Message]:
    message = _as_message(query)
    if len(message.question) != 1:
        raise ValueError("exactly one question required to build a response")
    response = dns.message.make_response(message)
    # make_response copies RD only; RFC 6840 Section 5.9 says CD is echoed too.
    response.flags |= message.flags & dns.flags.CD
    response.flags |= dns.flags.RA
    response.flags &= ~dns.flags.AA
    response.flags &= ~dns.flags.AD
    return message, response


def build_sinkhole_response(
    query: QueryLike,
    ttl: int = DEFAULT_SINKHOLE_TTL,
    strict_nxdomain: bool = False,
) -> dns.message.Message:
    """Build a blocked-domain response for the original question.

    * ``A``     -> NOERROR, ``0.0.0.0``
    * ``AAAA``  -> NOERROR, ``::``
    * other     -> NOERROR with empty answer (NODATA)
    * strict    -> NXDOMAIN with empty answer
    """
    if ttl < 0:
        raise ValueError("ttl must be non-negative")
    message, response = _base_response(query)

    if strict_nxdomain:
        response.set_rcode(dns.rcode.NXDOMAIN)
        return response

    response.set_rcode(dns.rcode.NOERROR)
    q = message.question[0]
    if q.rdclass == dns.rdataclass.IN:
        if q.rdtype == dns.rdatatype.A:
            response.answer.append(
                dns.rrset.from_text(q.name, ttl, q.rdclass, dns.rdatatype.A, SINKHOLE_IPV4)
            )
        elif q.rdtype == dns.rdatatype.AAAA:
            response.answer.append(
                dns.rrset.from_text(q.name, ttl, q.rdclass, dns.rdatatype.AAAA, SINKHOLE_IPV6)
            )
    # All other types/classes: NODATA (question retained by make_response).
    return response


def build_servfail_response(query: QueryLike) -> dns.message.Message:
    """Build a SERVFAIL response preserving the original question."""
    _, response = _base_response(query)
    response.set_rcode(dns.rcode.SERVFAIL)
    return response
