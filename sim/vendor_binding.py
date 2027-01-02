"""Versioned manufacturer-behavior boundary separate from INET device models.

A physical NED binding does *not* imply Cisco IOS, FortiOS, or other vendor
CLI/configuration semantics. Non-generic profiles are intentionally rejected
until a source-controlled adapter and engine evidence are supplied.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any, Mapping, Sequence

from .domain import DocumentError

PROFILE_RE = re.compile(r"^[a-z][a-z0-9-]*(?:\.[a-z][a-z0-9-]*)+@[1-9][0-9]{0,4}$")


@dataclass(frozen=True)
class VendorBehaviorContract:
    """Trusted backend-specific behavior implementation, never just a label."""
    id: str
    engine: str
    inet_version: str
    supported_ned_types: frozenset[str]
    behavior: str


# An INET generic node is not a Cisco/Fortinet model. These brands are
# deliberately absent from the *executable* registry.
VENDOR_EXECUTION_BINDINGS: tuple[VendorBehaviorContract, ...] = (
    VendorBehaviorContract(
        id="inet.generic@1", engine="inet", inet_version="4.7.0",
        supported_ned_types=frozenset({
            "inet.node.inet.StandardHost",
            "inet.node.inet.Router",
            "inet.node.inet.MulticastRouter",
            "inet.node.ospfv2.OspfRouter",
            "inet.node.ethernet.EthernetSwitch",
            "inet.networklayer.configurator.ipv4.Ipv4NetworkConfigurator",
        }),
        behavior="generic-inet-model-not-a-real-vendor",
    ),
)


def validate_vendor_execution(
    document: Mapping[str, Any],
    inventory: Mapping[str, Any],
    *, bindings: Sequence[VendorBehaviorContract] = VENDOR_EXECUTION_BINDINGS,
) -> None:
    indexed: dict[str, VendorBehaviorContract] = {}
    for item in bindings:
        if item.id in indexed or not PROFILE_RE.fullmatch(item.id):
            raise DocumentError("INVALID_VENDOR_BINDING_REGISTRY",
                                "ambiguous or malformed vendor behavior binding")
        indexed[item.id] = item
    for device in document["elements"]:
        if device["kind"] != "network.device":
            continue
        props = device["properties"]
        name = props.get("vendorProfile")
        if name is None:
            continue
        if not isinstance(name, str) or not PROFILE_RE.fullmatch(name):
            raise DocumentError("INVALID_VENDOR_PROFILE", "invalid versioned vendor profile")
        registration = indexed.get(name)
        if registration is None:
            raise DocumentError(
                "VENDOR_BEHAVIOR_NOT_VERIFIED",
                name + " is documentation-only; no verified vendor-specific INET adapter exists",
            )
        model = props.get("binding")
        if (not isinstance(model, dict) or model.get("engine") != registration.engine
                or model.get("nedType") not in registration.supported_ned_types
                or inventory.get("inet", {}).get("version") != registration.inet_version):
            raise DocumentError("VENDOR_BEHAVIOR_NOT_VERIFIED",
                                name + " is incompatible with the versioned engine model")
        if registration.behavior != "generic-inet-model-not-a-real-vendor":
            # Other manufacturer profiles must have a separate reviewed,
            # source-controlled lowering/evidence contract before enabling.
            raise DocumentError("VENDOR_BEHAVIOR_NOT_VERIFIED",
                                "unverified vendor semantics may not be executed")
