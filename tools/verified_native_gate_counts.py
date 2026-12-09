"""Independent parsing of real native gateSize() scalar evidence.

Never infer instance gate count from NED defaults; only consume bounded raw
OMNeT++ .sca records from the compiled GateVectorSizeProbe module.
"""
from __future__ import annotations

import re
import shlex
from typing import Mapping

GATE_NAMES = (
    "probe.hostB.ethg",
    "probe.hostB.pppg",
    "probe.hostA.radioIn",
    "probe.accessPoint.radioIn",
    "probe.accessPoint.ethg",
    "probe.hostB.ethg.connectedPairs",
    "probe.hostB.ethg.unconnectedPairs",
)
MAX_NATIVE_SCALAR_BYTES = 2 * 1024 * 1024


def parse_native_gate_size_scalars(
    raw: bytes, *, network_name: str,
) -> dict[str, int]:
    if (not isinstance(raw, bytes) or len(raw) > MAX_NATIVE_SCALAR_BYTES
            or not re.fullmatch(r"SimNetwork_[A-Za-z0-9_]+", network_name)):
        raise ValueError("untrusted native gate-scalar input")
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise ValueError("invalid native scalar text") from error
    observed: dict[str, int] = {}
    module_path = network_name + ".gateProbe"
    for line in lines:
        if not line.startswith("scalar "):
            continue
        try:
            parts = shlex.split(line)
        except ValueError as error:
            raise ValueError("malformed native scalar line") from error
        if len(parts) != 4:
            raise ValueError("malformed native scalar column count")
        _, module, key, value = parts
        if key not in GATE_NAMES:
            continue
        if module != module_path:
            raise ValueError("native gate probe scalar has wrong module owner")
        if key in observed or not re.fullmatch(r"[0-9]{1,3}", value):
            raise ValueError("duplicate or nonintegral native gate count")
        number = int(value)
        if number > 256:
            raise ValueError("native gate vector size exceeds safety bound")
        observed[key] = number
    if set(observed) != set(GATE_NAMES):
        raise ValueError("missing native gate vector proof scalars: "
                         + ", ".join(sorted(set(GATE_NAMES) - set(observed))))
    return dict(sorted(observed.items()))


def verify_native_gate_size_control(
    base: Mapping[str, int], enlarged: Mapping[str, int],
) -> dict[str, object]:
    """Two native runs must differ only in the extra unconnected ethg[] gate."""
    if set(base) != set(GATE_NAMES) or set(enlarged) != set(GATE_NAMES):
        raise ValueError("incomplete native gate-size comparison")
    expected = {
        "probe.hostB.ethg": (1, 2),
        "probe.hostB.pppg": (0, 0),
        "probe.hostA.radioIn": (1, 1),
        "probe.accessPoint.radioIn": (1, 1),
        "probe.accessPoint.ethg": (1, 1),
        "probe.hostB.ethg.connectedPairs": (1, 1),
        "probe.hostB.ethg.unconnectedPairs": (0, 1),
    }
    for key, (first, second) in expected.items():
        if type(base[key]) is not int or type(enlarged[key]) is not int:
            raise ValueError("native gate size is not an integer: " + key)
        if (base[key], enlarged[key]) != (first, second):
            raise ValueError("native gate-size control mismatch at " + key)
    return {
        "status": "TWO_NATIVE_RUNTIME_GATE_VECTOR_AND_CONNECTION_CASES_VERIFIED",
        "changedGate": "probe.hostB.ethg",
        "onlyConnectedEthgPair": 1,
        "baseObserved": dict(sorted(base.items())),
        "enlargedObserved": dict(sorted(enlarged.items())),
        "limits": [
            "Counts are specific to two actual pinned INET network instances, not all compatible NED modules.",
            "No packet-delivery or generic NED/INI gate-size evaluation is inferred.",
        ],
    }


def verify_native_gate_size_matrix(
    explicit_one: Mapping[str, int],
    explicit_two: Mapping[str, int],
    parameter_two: Mapping[str, int],
    gate_increment_one: Mapping[str, int],
) -> dict[str, object]:
    """Cross-check two independent mechanisms against explicit sizes.

    A parameter assignment must reproduce the explicit two-port instance;
    NED gate++ must reproduce one connected port without a manual gate-size
    declaration. This asserts neither universal NED evaluation nor a
    generalized product cable policy.
    """
    base = verify_native_gate_size_control(explicit_one, explicit_two)
    for label, observed, expected in (
        ("instance-parameter-size-two", parameter_two, explicit_two),
        ("gate-plusplus-auto-one", gate_increment_one, explicit_one),
    ):
        if set(observed) != set(GATE_NAMES):
            raise ValueError(label + ": incomplete native scalar proof")
        if any(type(observed[name]) is not int
               or observed[name] != expected[name] for name in GATE_NAMES):
            raise ValueError(label + ": native sizes or physical gate connections differ")
    return {
        "status": "FOUR_NATIVE_GATE_SIZE_AND_CONNECTION_CASES_VERIFIED",
        "explicitControl": base,
        "parameterTwoObserved": dict(sorted(parameter_two.items())),
        "gateIncrementOneObserved": dict(sorted(gate_increment_one.items())),
        "limitations": [
            "Four concrete pinned engine configurations only, not a generic NED interpreter.",
            "The native gate++ connection is a physical external gate pair, not additional automatic app support.",
        ],
    }
