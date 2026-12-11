"""Fail-closed *native* expired DHCP lease starvation/reclamation oracle.

This verifies a deliberately non-renewing OWNER whose actual interface
unbinds at 30s. The upstream server fails to reuse .100 from its single
address pool at 31s; an isolated research correction reclaims the stale
entry, and another independently instantiated StandardHost binds .100.
Source-only synthetic tests are NOT native proof.
"""
from __future__ import annotations

from decimal import Decimal, InvalidOperation
import ipaddress
import re
import shlex
from typing import Any, Mapping

from sim.verified_native_dhcp_pool import _observations

ADDRESS = "192.0.2.100"
SERVER_IP = "192.0.2.1"
MASK = "255.255.255.0"
PREFIX = "dhcpExpiry."
PHASES = ("before", "ownerBound", "expired", "after")
HOSTS = ("client", "challenger")
FIELDS = ("unassigned", "address", "netmask")
KEYS = frozenset(PREFIX + phase + "." + host + "." + field
                 for phase in PHASES for host in HOSTS for field in FIELDS)
_NUMBER = re.compile(r"(?:0|[1-9][0-9]{0,9})(?:\.[0-9]{1,16})?(?:[eE]\+?[0-9]{1,2})?\Z")
_NETWORK = re.compile(r"SimNetwork_[A-Za-z0-9_]{1,90}\Z")
MAX_SCALAR_BYTES = 2 * 1024 * 1024
BASELINE = ("discover", "offer", "request", "ack", "discover")
RECLAIMED = BASELINE + ("offer", "request", "ack")
MATCH_FIELDS = (
    "messageType", "xid", "clientMac", "requestedIPv4", "ciaddr",
    "yiaddr", "giaddr", "serverIdentifier", "leaseSeconds", "renewSeconds",
    "rebindSeconds", "subnetMask", "sourceIPv4", "destinationIPv4",
    "sourceUdpPort", "destinationUdpPort", "ethernetSourceMac",
    "ethernetDestinationMac", "dhcpPayloadSha256", "ipv4ChecksumValid",
    "udpChecksumStatus", "vlanIds",
)


def parse_expiry_native_scalars(raw: bytes, *, network: str) -> dict[str, int]:
    if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_SCALAR_BYTES
            or type(network) is not str or _NETWORK.fullmatch(network) is None):
        raise ValueError("unapproved native DHCP expiry scalar evidence")
    try:
        lines = raw.decode("utf-8", "strict").splitlines()
    except UnicodeDecodeError as error:
        raise ValueError("DHCP expiry native scalar is not UTF-8") from error
    observed: dict[str, int] = {}
    module = network + ".dhcpExpiryAddressProbe"
    for line in lines:
        if not line.startswith("scalar "):
            continue
        try:
            cols = shlex.split(line)
        except ValueError as error:
            raise ValueError("malformed DHCP expiry native scalar line") from error
        if len(cols) != 4:
            raise ValueError("malformed DHCP expiry native scalar columns")
        _, owner, key, numeric = cols
        if key not in KEYS:
            continue
        if owner != module:
            raise ValueError("DHCP expiry scalar belongs to wrong native module")
        if key in observed or _NUMBER.fullmatch(numeric) is None:
            raise ValueError("duplicate or malformed DHCP expiry scalar")
        try:
            value = Decimal(numeric)
        except InvalidOperation as error:
            raise ValueError("invalid DHCP expiry native scalar number") from error
        if (not value.is_finite() or value != int(value)
                or value > 0xFFFFFFFF):
            raise ValueError("DHCP expiry scalar is not uint32")
        observed[key] = int(value)
    if set(observed) != KEYS:
        raise ValueError("incomplete original DHCP expiry interface-state samples")
    return dict(sorted(observed.items()))


def _state(values: Mapping[str, int], phase: str, host: str,
           expected: str | None) -> None:
    root = PREFIX + phase + "." + host + "."
    numeric = 0 if expected is None else int(ipaddress.IPv4Address(expected))
    if (values[root + "address"] != numeric
            or values[root + "unassigned"] != (1 if expected is None else 0)
            or (expected is not None
                and values[root + "netmask"] != int(ipaddress.IPv4Address(MASK)))):
        raise ValueError("native DHCP expiry real host IPv4 interface state changed")


def _first_dora(group: list[dict[str, Any]], owner: str) -> None:
    discover, offer, request, ack = group[:4]
    if (any(packet.get("clientMac") != owner for packet in group[:4])
            or discover.get("requestedIPv4") is not None
            or discover.get("ethernetSourceMac") != owner
            or offer.get("yiaddr") != ADDRESS
            or request.get("requestedIPv4") != ADDRESS
            or ack.get("yiaddr") != ADDRESS
            or ack.get("leaseSeconds") != 30
            or ack.get("renewSeconds") != 15
            or ack.get("rebindSeconds") != 26
            or ack.get("subnetMask") != MASK
            or any(packet.get("serverIdentifier") != SERVER_IP
                   for packet in (offer, request, ack))
            or discover.get("xid") != offer.get("xid")
            or request.get("xid") != ack.get("xid")):
        raise ValueError("native DHCP expiry owner's real initial DORA unproven")


def verify_native_dhcp_expired_lease_reclamation(
    upstream_server: Mapping[str, Any],
    corrected_server: Mapping[str, Any],
    upstream_owner: Mapping[str, Any],
    corrected_owner: Mapping[str, Any],
    upstream_challenger: Mapping[str, Any],
    corrected_challenger: Mapping[str, Any],
    upstream_scalars: Mapping[str, int],
    corrected_scalars: Mapping[str, int],
) -> dict[str, Any]:
    original = _observations(upstream_server, label="expired upstream server")
    guarded = _observations(corrected_server, label="expired research server")
    if (tuple(item.get("messageType") for item in original) != BASELINE
            or tuple(item.get("messageType") for item in guarded) != RECLAIMED):
        raise ValueError("native expired lease original versus research DHCP sequence mismatch")
    owner, claimant = original[0].get("clientMac"), original[4].get("clientMac")
    if (not isinstance(owner, str) or not isinstance(claimant, str)
            or owner == claimant
            or any(p.get("clientMac") != owner for p in original[:4])
            or any(p.get("clientMac") != owner for p in guarded[:4])
            or original[4].get("clientMac") != claimant
            or any(p.get("clientMac") != claimant for p in guarded[4:])):
        raise ValueError("expired lease requires two independent native BOOTP identities")
    for idx, baseline in enumerate(original):
        if any(baseline.get(field) != guarded[idx].get(field)
               for field in MATCH_FIELDS):
            raise ValueError("expired DHCP lease source/control packet baseline changed")
    for label, packets in (("upstream", original), ("research", guarded)):
        timestamps = [Decimal(str(packet["timeSeconds"])) for packet in packets]
        if (timestamps != sorted(timestamps)
                or timestamps[4] <= timestamps[3]
                or timestamps[4] < Decimal("31")
                or timestamps[-1] >= Decimal("33")):
            raise ValueError(label + ": expired DHCP lease packet timing invalid")
        if any(packet.get("ipv4ChecksumValid") is not True
               or packet.get("udpChecksumStatus") != "VALID" for packet in packets):
            raise ValueError(label + ": expired DHCP lease packet checksums invalid")
        _first_dora(packets, owner)
    for packet in (original[4], guarded[4]):
        if (packet.get("requestedIPv4") is not None
                or packet.get("ciaddr") != "0.0.0.0"
                or packet.get("sourceIPv4") != "0.0.0.0"
                or packet.get("sourceUdpPort") != 68
                or packet.get("destinationUdpPort") != 67
                or packet.get("ethernetSourceMac") != claimant):
            raise ValueError("expired DHCP challenger was not a real ordinary second client")
    _, offer, request, ack = guarded[4:]
    if (offer.get("yiaddr") != ADDRESS
            or request.get("requestedIPv4") != ADDRESS
            or ack.get("yiaddr") != ADDRESS
            or ack.get("subnetMask") != MASK
            or ack.get("leaseSeconds") != 30
            or any(packet.get("serverIdentifier") != SERVER_IP
                   for packet in (offer, request, ack))
            or guarded[4].get("xid") != offer.get("xid")
            or request.get("xid") != ack.get("xid")):
        raise ValueError("research DHCP server did not allocate expired free pool address")
    for case_name, server, own, alt in (
        ("upstream", original, upstream_owner, upstream_challenger),
        ("research", guarded, corrected_owner, corrected_challenger),
    ):
        owner_packets = _observations(own, label=case_name + " original host")
        challenger_packets = _observations(alt, label=case_name + " challenger host")
        # On the shared switch, all three recorders see the same L2
        # broadcast DHCP frames (not just traffic originating at their own
        # port). Source-bound native run 48679792130 confirmed this.
        # Require the ENTIRE frame sequence in each original NIC PCAP,
        # not a weaker filtered-only subset that could miss extra packets.
        server_bytes = [(p.get("dhcpPayloadSha256"), p.get("clientMac"),
                         p.get("messageType")) for p in server]
        for physical, source in ((owner_packets, "owner.eth0"),
                                 (challenger_packets, "challenger.eth0")):
            captured = [(p.get("dhcpPayloadSha256"), p.get("clientMac"),
                         p.get("messageType")) for p in physical]
            if captured != server_bytes:
                raise ValueError(
                    case_name + ": expired DHCP raw Ethernet recorders disagree at "
                    + source)
        if any(packet.get("clientMac") not in {owner, claimant}
               for packet in owner_packets + challenger_packets):
            raise ValueError(case_name + ": unknown native BOOTP identity on shared switch")
    for label, values in (("upstream", upstream_scalars),
                          ("research", corrected_scalars)):
        if (set(values) != KEYS
                or any(type(v) is not int or v < 0 or v > 0xFFFFFFFF
                       for v in values.values())):
            raise ValueError(label + ": incomplete native DHCP expiry scalar map")
        for host in HOSTS:
            _state(values, "before", host, None)
        _state(values, "ownerBound", "client", ADDRESS)
        _state(values, "ownerBound", "challenger", None)
        for host in HOSTS:
            _state(values, "expired", host, None)
        _state(values, "after", "client", None)
    _state(upstream_scalars, "after", "challenger", None)
    _state(corrected_scalars, "after", "challenger", ADDRESS)
    return {
        "status": "TWO_REAL_INET_HOSTS_EXPIRED_ONE_SLOT_LEASE_RESEARCH_NEGATIVE_AND_CONTROL_VERIFIED",
        "poolCapacity": 1,
        "leaseSeconds": 30,
        "ownerNativeIpv4BeforeExpiry": ADDRESS,
        "ownerNativeIpv4AfterExpiry": "UNASSIGNED",
        "upstreamNextHostIpv4": "UNASSIGNED",
        "researchNextHostIpv4": ADDRESS,
        "realHostInterfaceStatesObserved": True,
        "originalPhysicalPcapRecordersCompared": 6,
        "clientRenewalIntentionallySuppressed": True,
        "normalClientT1T2AndRebindingProven": False,
        "serverReleaseOrActualProductionExpirySafetyProven": False,
        "productBindingAuthorized": False,
        "fullRfc2131ComplianceProven": False,
    }
