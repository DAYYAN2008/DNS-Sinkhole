"""Policy Time Machine replay and synthetic DoH traffic simulation package (Phase 5)."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from backend.simulation.profiles import VALID_PROFILES, PlannedQuery, generate_query_plan
    from backend.simulation.replay import (
        CHANGE_ALLOW_TO_BLOCK,
        CHANGE_BLOCK_TO_ALLOW,
        ChangedDomainImpact,
        ClientImpact,
        PolicyReplayResult,
        get_shadow_impact_summary,
        replay_historical_events,
    )
    from backend.simulation.traffic_generator import (
        SyntheticTrafficGenerator,
        TrafficRunSummary,
        build_wire_query,
        encode_rfc8484_dns_param,
        is_sinkholed_response,
    )

__all__ = [
    "CHANGE_ALLOW_TO_BLOCK",
    "CHANGE_BLOCK_TO_ALLOW",
    "ChangedDomainImpact",
    "ClientImpact",
    "PlannedQuery",
    "PolicyReplayResult",
    "SyntheticTrafficGenerator",
    "TrafficRunSummary",
    "VALID_PROFILES",
    "build_wire_query",
    "encode_rfc8484_dns_param",
    "generate_query_plan",
    "get_shadow_impact_summary",
    "is_sinkholed_response",
    "replay_historical_events",
]

_PROFILES_ATTRS = frozenset({"VALID_PROFILES", "PlannedQuery", "generate_query_plan"})
_REPLAY_ATTRS = frozenset(
    {
        "CHANGE_ALLOW_TO_BLOCK",
        "CHANGE_BLOCK_TO_ALLOW",
        "ChangedDomainImpact",
        "ClientImpact",
        "PolicyReplayResult",
        "get_shadow_impact_summary",
        "replay_historical_events",
    }
)
_GENERATOR_ATTRS = frozenset(
    {
        "SyntheticTrafficGenerator",
        "TrafficRunSummary",
        "build_wire_query",
        "encode_rfc8484_dns_param",
        "is_sinkholed_response",
    }
)


def __getattr__(name: str) -> Any:
    if name in _PROFILES_ATTRS:
        from backend.simulation import profiles

        return getattr(profiles, name)
    if name in _REPLAY_ATTRS:
        from backend.simulation import replay

        return getattr(replay, name)
    if name in _GENERATOR_ATTRS:
        from backend.simulation import traffic_generator

        return getattr(traffic_generator, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
