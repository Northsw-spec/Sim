"""Narrow, native-tested INET physical channel parameter admission policy.

An upstream NED channel declaration alone is NOT an executable channel
parameter adapter. The product currently verifies these three combinations:
Ethernet Eth100M and Eth1G with optional typed delay (both independently
native tested and product-authored), and PPP Cable with explicit rate/delay.
Unknown NED channel parameters remain editable source facts but are not
granted executable meaning by this module.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping, Sequence

from .domain import DocumentError

INET_VERSION = "4.7.0"
_ETH_SOURCE_SHA = "4dbfeef3bf4d791ab4c61546ae8ed829829fe6ecb6a68ec1891e0118725fd165"
_CABLE_SOURCE_SHA = "c7b6d9d69d51596c7d94251fd6c3ea94092fc3e65d5c292f992b35fd34139b26"

# Strict subsets of the existing safe scalar serialization grammar. The
# rate field belongs to OMNeT++ DatarateChannel @unit(bps), not arbitrary
# typed 'quantity' strings such as 100B or 1MB.
_RATE_RE = re.compile(r"(0|[1-9][0-9]*)(?:\.([0-9]+))?(bps|Kbps|Mbps|Gbps|Tbps)\Z")
_DELAY_RE = re.compile(r"(0|[1-9][0-9]*)(?:\.([0-9]+))?(ns|us|ms|s|min|h)\Z")


@dataclass(frozen=True)
class ExecutableChannelProfile:
    channel_type: str
    media_kind: str
    source_sha256: str
    # In the current pinned native suite an Ethernet rate is fixed by the
    # concrete channel NED type, while PPP is explicitly authored.
    required_parameters: tuple[str, ...] = ()
    # Only independently observed channel-parameter overrides may be
    # optional. Both Ethernet channel profiles have separate actual
    # cDatarateChannel 5ms/50ns observations and product-authored UDP proofs.
    optional_parameters: tuple[str, ...] = ()


EXECUTABLE_CHANNEL_PROFILES: tuple[ExecutableChannelProfile, ...] = (
    ExecutableChannelProfile(
        "inet.node.ethernet.Eth100M", "network.ethernet", _ETH_SOURCE_SHA,
        optional_parameters=("delay",),
    ),
    ExecutableChannelProfile(
        "inet.node.ethernet.Eth1G", "network.ethernet", _ETH_SOURCE_SHA,
        optional_parameters=("delay",),
    ),
    ExecutableChannelProfile(
        "inet.common.Cable", "network.ppp", _CABLE_SOURCE_SHA,
        ("datarate", "delay"),
    ),
)


def require_channel_parameter_profile(
    channel_type: str | None,
    media_kind: str,
    parameters: Mapping[str, Any],
    *,
    inet_version: str = INET_VERSION,
    profiles: Sequence[ExecutableChannelProfile] = EXECUTABLE_CHANNEL_PROFILES,
) -> ExecutableChannelProfile:
    """Reject unreviewed channel fields and invalid physical dimensions.

    Requiring matching profile, declared fields and scoped units *adds* to
    normal NED type/channel shape and adapter checks; it does not replace
    their version, channel-inheritance or packet-delivery proof.
    """
    if inet_version != INET_VERSION:
        raise DocumentError(
            "UNSUPPORTED_BINDING",
            "channel parameters require pinned INET " + INET_VERSION,
        )
    identities = [(p.channel_type, p.media_kind) for p in profiles]
    if len(set(identities)) != len(identities) or any(
        not p.channel_type or not p.media_kind or not p.source_sha256
        or len(p.required_parameters) != len(set(p.required_parameters))
        or len(p.optional_parameters) != len(set(p.optional_parameters))
        or set(p.required_parameters) & set(p.optional_parameters)
        for p in profiles
    ):
        raise DocumentError(
            "AMBIGUOUS_PHYSICAL_BINDING",
            "duplicate or invalid pinned channel parameter profiles",
        )
    matching = [
        p for p in profiles if (p.channel_type, p.media_kind)
        == (channel_type, media_kind)
    ]
    if len(matching) != 1:
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            "NED channel type has no verified parameter profile for "
            + media_kind + ": " + str(channel_type),
        )
    profile = matching[0]
    if not isinstance(parameters, Mapping):
        raise DocumentError("INVALID_PARAMETER", "channel parameters must be an object")
    required = set(profile.required_parameters)
    optional = set(profile.optional_parameters)
    authored = set(parameters)
    if not required <= authored or not authored <= required | optional:
        raise DocumentError(
            "UNVERIFIED_CHANNEL_PARAMETER",
            profile.channel_type + " requires "
            + (", ".join(sorted(required)) if required else "zero mandatory fields")
            + " and permits only " + ", ".join(sorted(optional or required))
            + " additionally reviewed channel parameters",
        )

    for field in sorted(authored):
        item = parameters[field]
        if (not isinstance(item, Mapping)
                or set(item) != {"type", "value"}
                or type(item.get("value")) is not str):
            raise DocumentError(
                "UNVERIFIED_CHANNEL_PARAMETER",
                "channel parameter " + field + " requires a typed NED literal",
            )
        value = item["value"]
        if field == "datarate":
            if item.get("type") != "quantity":
                raise DocumentError(
                    "UNVERIFIED_CHANNEL_PARAMETER",
                    "datarate requires an explicitly typed bit/s quantity",
                )
            parsed = _RATE_RE.fullmatch(value)
            if parsed is None or not any(
                ch in "123456789"
                for part in (parsed.group(1), parsed.group(2) or "")
                for ch in part
            ):
                raise DocumentError(
                    "UNVERIFIED_CHANNEL_PARAMETER",
                    "datarate must be strictly positive and use bit/s units",
                )
        elif field == "delay":
            if item.get("type") != "duration" or not _DELAY_RE.fullmatch(value):
                raise DocumentError(
                    "UNVERIFIED_CHANNEL_PARAMETER",
                    "delay requires a nonnegative duration in supported time units",
                )
        else:
            # Defensive protection against accidentally extending the
            # executable catalogue without a reviewed field validator.
            raise DocumentError(
                "UNVERIFIED_CHANNEL_PARAMETER",
                "channel parameter has no dedicated reviewed validator: " + field,
            )
    return profile
