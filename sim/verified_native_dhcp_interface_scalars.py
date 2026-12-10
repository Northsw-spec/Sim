"""Independent bounded .sca proof of the REAL native DHCP IPv4 interface table.

Only original OMNeT++ cSimpleModule recordScalar() records count. An application
log saying "lease assigned" is NOT source evidence for actual interface state.
"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
import ipaddress
import re
import shlex

PROBE_MODULE = "dhcpAddressProbe"
KEYS = frozenset({
    "dhcpProbe.before.unassigned", "dhcpProbe.before.address",
    "dhcpProbe.before.netmask", "dhcpProbe.after.unassigned",
    "dhcpProbe.after.address", "dhcpProbe.after.netmask",
})
MAX_SCALAR_BYTES = 2 * 1024 * 1024
_NAME = re.compile(r"SimNetwork_[A-Za-z0-9_]{1,90}\Z")
_NUMERIC = re.compile(
    r"(?:0|[1-9][0-9]{0,9})(?:\.[0-9]{1,16})?(?:[eE]\+?[0-9]{1,2})?\Z"
)


def parse_dhcp_ipv4_native_scalars(raw: bytes, *, network: str) -> dict[str, int]:
    if (type(raw) is not bytes or len(raw) > MAX_SCALAR_BYTES
            or not isinstance(network, str) or not _NAME.fullmatch(network)):
        raise ValueError("untrusted native DHCP scalar evidence")
    try:
        lines = raw.decode("utf-8", "strict").splitlines()
    except UnicodeDecodeError as error:
        raise ValueError("native DHCP scalar evidence is not UTF-8") from error
    observed: dict[str, int] = {}
    module = network + "." + PROBE_MODULE
    for line in lines:
        if not line.startswith("scalar "):
            continue
        try:
            cols = shlex.split(line)
        except ValueError as error:
            raise ValueError("malformed DHCP scalar record") from error
        if len(cols) != 4:
            raise ValueError("malformed DHCP scalar column count")
        _, owner, key, value = cols
        if key not in KEYS:
            continue
        if owner != module:
            raise ValueError("DHCP scalar has incorrect native module owner")
        if key in observed or _NUMERIC.fullmatch(value) is None:
            raise ValueError("duplicate or malformed DHCP scalar")
        try:
            numeric = Decimal(value)
        except InvalidOperation as error:
            raise ValueError("malformed DHCP scalar value") from error
        if (not numeric.is_finite() or numeric != int(numeric)
                or numeric > 0xFFFFFFFF):
            raise ValueError("nonintegral or out-of-range DHCP IPv4 value")
        observed[key] = int(numeric)
    if set(observed) != KEYS:
        raise ValueError("missing native DHCP IPv4 scalar: "
                         + ", ".join(sorted(KEYS - set(observed))))
    return dict(sorted(observed.items()))


def verify_dhcp_ipv4_native_control(
    positive: dict[str, int], no_server: dict[str, int],
) -> dict[str, object]:
    """The native interface stays unassigned without a DHCP server."""
    if set(positive) != KEYS or set(no_server) != KEYS:
        raise ValueError("incomplete native DHCP IPv4 scalar control")
    if any(type(x) is not int or x < 0 or x > 0xFFFFFFFF
           for case in (positive, no_server) for x in case.values()):
        raise ValueError("DHCP IPv4 scalars must be unsigned native integers")
    prefix = "dhcpProbe."
    for label, case in (("offer", positive), ("no-server", no_server)):
        if (case[prefix + "before.unassigned"] != 1
                or case[prefix + "before.address"] != 0):
            raise ValueError(label + ": client IPv4 already assigned before DHCP")
    wanted = int(ipaddress.IPv4Address("192.0.2.100"))
    mask = int(ipaddress.IPv4Address("255.255.255.0"))
    if (positive[prefix + "after.unassigned"] != 0
            or positive[prefix + "after.address"] != wanted
            or positive[prefix + "after.netmask"] != mask):
        raise ValueError("positive native client lease IPv4 address/mask mismatch")
    if (no_server[prefix + "after.unassigned"] != 1
            or no_server[prefix + "after.address"] != 0):
        raise ValueError("no-server control unexpectedly acquired an IPv4 address")
    return {
        "status": "TWO_NATIVE_INTERFACE_TABLE_STATES_VERIFIED",
        "clientInterface": "eth0",
        "beforeTime": "end of INITSTAGE_LAST (before event t=0)",
        "afterTime": "t=1s",
        "positiveAddress": "192.0.2.100",
        "positiveNetmask": "255.255.255.0",
        "negativeAddressUnassigned": True,
        "positiveScalars": dict(sorted(positive.items())),
        "negativeScalars": dict(sorted(no_server.items())),
        "limitations": [
            "The probe samples two instants, not a byte-level DHCP decoder.",
            "Only one pinned INET StandardHost Ethernet interface and one pool are proven.",
            "No v3 executable DHCP GraphBindingContract is registered.",
        ],
    }
