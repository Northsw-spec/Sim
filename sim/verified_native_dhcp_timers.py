"""Fail-closed native proof of unmodified pinned INET DHCP T1 and T2 traffic.

Two actual pinned server runs on the same 3-StandardHost EthernetSwitch
topology. Positive server ACKs T1 (~15s); negative research server
deliberately drops all ciaddr renewal requests so the original client
broadcasts a T2 rebinding request (~26s). Both real interfaces remain
bound through t=27s, before 30s expiry. Synthetic tests only exercise
this oracle; they are not native evidence or full RFC 2131 certification.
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
PREFIX = "dhcpTimers."
PHASES = ("before", "ownerBound", "t1", "t2")
HOSTS = ("client", "challenger")
FIELDS = ("unassigned", "address", "netmask")
KEYS = frozenset(PREFIX + phase + "." + host + "." + field
                 for phase in PHASES for host in HOSTS for field in FIELDS)
_NUMBER = re.compile(r"(?:0|[1-9][0-9]{0,9})(?:\.[0-9]{1,16})?(?:[eE]\+?[0-9]{1,2})?\Z")
_NETWORK = re.compile(r"SimNetwork_[A-Za-z0-9_]{1,90}\Z")
MAX_SCALAR_BYTES = 2 * 1024 * 1024
POSITIVE_TYPES = ("discover", "offer", "request", "ack", "request", "ack")
NEGATIVE_TYPES = ("discover", "offer", "request", "ack", "request", "request")
BASELINE_FIELDS = (
    "messageType", "xid", "clientMac", "requestedIPv4", "ciaddr", "yiaddr",
    "serverIdentifier", "leaseSeconds", "renewSeconds", "rebindSeconds",
    "subnetMask", "sourceIPv4", "destinationIPv4", "sourceUdpPort",
    "destinationUdpPort", "ethernetSourceMac", "ethernetDestinationMac",
    "dhcpPayloadSha256", "ipv4ChecksumValid", "udpChecksumStatus", "vlanIds",
)


def parse_native_dhcp_timer_scalars(raw: bytes, *, network: str) -> dict[str, int]:
    if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_SCALAR_BYTES
            or type(network) is not str or _NETWORK.fullmatch(network) is None):
        raise ValueError("unapproved native DHCP T1/T2 scalar evidence")
    try:
        lines = raw.decode("utf-8", "strict").splitlines()
    except UnicodeDecodeError as error:
        raise ValueError("native DHCP T1/T2 scalar not UTF-8") from error
    observed: dict[str, int] = {}
    module = network + ".dhcpTimerAddressProbe"
    for line in lines:
        if not line.startswith("scalar "):
            continue
        try:
            cols = shlex.split(line)
        except ValueError as error:
            raise ValueError("malformed DHCP T1/T2 scalar line") from error
        if len(cols) != 4:
            raise ValueError("malformed DHCP T1/T2 scalar columns")
        _, owner, key, numeric = cols
        if key not in KEYS:
            continue
        if owner != module:
            raise ValueError("native DHCP timer scalar belongs to wrong probe")
        if key in observed or _NUMBER.fullmatch(numeric) is None:
            raise ValueError("duplicate or malformed DHCP timer scalar")
        try:
            value = Decimal(numeric)
        except InvalidOperation as error:
            raise ValueError("invalid native DHCP timer scalar number") from error
        if not value.is_finite() or value != int(value) or value > 0xFFFFFFFF:
            raise ValueError("native DHCP T1/T2 scalar is not uint32")
        observed[key] = int(value)
    if set(observed) != KEYS:
        raise ValueError("incomplete native DHCP T1/T2 host interface observations")
    return dict(sorted(observed.items()))


def _state(values: Mapping[str, int], phase: str, host: str,
           expected: str | None) -> None:
    root = PREFIX + phase + "." + host + "."
    numeric = 0 if expected is None else int(ipaddress.IPv4Address(expected))
    if (values[root + "address"] != numeric
            or values[root + "unassigned"] != (1 if expected is None else 0)
            or (expected is not None and
                values[root + "netmask"] != int(ipaddress.IPv4Address(MASK)))):
        raise ValueError("native DHCP timer real IPv4 interface table mismatch")


def _checksum_and_timing(group: list[dict[str, Any]], *, name: str) -> list[Decimal]:
    if any(p.get("ipv4ChecksumValid") is not True
           or p.get("udpChecksumStatus") != "VALID" for p in group):
        raise ValueError(name + ": T1/T2 native DHCP checksum invalid")
    try:
        times = [Decimal(str(packet["timeSeconds"])) for packet in group]
    except (ValueError, KeyError, InvalidOperation) as error:
        raise ValueError(name + ": invalid native T1/T2 PCAP timestamps") from error
    if (not all(t.is_finite() and t >= 0 for t in times)
            or times != sorted(times)
            or times[3] >= Decimal("1")
            or not Decimal("15") <= times[4] < Decimal("16")
            or times[-1] >= Decimal("28")):
        raise ValueError(name + ": native DHCP renewal timer time ordering invalid")
    return times


def _paired_exchanges(first: list[dict[str, Any]], *, mac: str, name: str) -> None:
    discovery, offer, request, ack = first[:4]
    if (any(p.get("clientMac") != mac for p in first[:4])
            or discovery.get("requestedIPv4") is not None
            or discovery.get("ciaddr") != "0.0.0.0"
            or discovery.get("sourceIPv4") != "0.0.0.0"
            or discovery.get("ethernetSourceMac") != mac
            or offer.get("yiaddr") != ADDRESS
            or request.get("requestedIPv4") != ADDRESS
            or request.get("ciaddr") != "0.0.0.0"
            or ack.get("yiaddr") != ADDRESS
            or ack.get("leaseSeconds") != 30
            or ack.get("renewSeconds") != 15
            or ack.get("rebindSeconds") != 26
            or ack.get("subnetMask") != MASK
            or any(p.get("serverIdentifier") != SERVER_IP
                   for p in (offer, request, ack))
            or discovery.get("xid") != offer.get("xid")
            or request.get("xid") != ack.get("xid")):
        raise ValueError(name + ": initial native DHCP DORA lacks lease T1/T2 options")


def verify_native_dhcp_t1_t2(
    upstream_server: Mapping[str, Any],
    blackhole_server: Mapping[str, Any],
    upstream_owner: Mapping[str, Any],
    blackhole_owner: Mapping[str, Any],
    upstream_challenger: Mapping[str, Any],
    blackhole_challenger: Mapping[str, Any],
    upstream_scalars: Mapping[str, int],
    blackhole_scalars: Mapping[str, int],
) -> dict[str, Any]:
    """Prove the two real native client timer send paths, not full rebinding."""
    upstream = _observations(upstream_server, label="native original T1 ACK server")
    blocked = _observations(blackhole_server, label="native T1 T2 blackhole server")
    if (tuple(p.get("messageType") for p in upstream) != POSITIVE_TYPES
            or tuple(p.get("messageType") for p in blocked) != NEGATIVE_TYPES):
        raise ValueError("native DHCP positive T1 and negative T2 sequence mismatch")
    mac = upstream[0].get("clientMac")
    if (not isinstance(mac, str) or mac == "00:00:00:00:00:00"
            or any(p.get("clientMac") != mac for p in upstream + blocked)):
        raise ValueError("native T1/T2 client identity not bound to one host")
    for x, y in zip(upstream[:5], blocked[:5]):
        if any(x.get(field) != y.get(field) for field in BASELINE_FIELDS):
            raise ValueError("native DHCP T1/T2 source packet baseline changed")
    for name, group in (("normal", upstream), ("blackhole", blocked)):
        times = _checksum_and_timing(group, name=name)
        _paired_exchanges(group, mac=mac, name=name)
        renew = group[4]
        if (renew.get("messageType") != "request"
                or renew.get("clientMac") != mac
                or renew.get("ethernetSourceMac") != mac
                or renew.get("ciaddr") != ADDRESS
                or renew.get("requestedIPv4") is not None
                or renew.get("serverIdentifier") is not None
                or renew.get("sourceIPv4") != ADDRESS
                or renew.get("destinationIPv4") != SERVER_IP
                or renew.get("sourceUdpPort") != 68
                or renew.get("destinationUdpPort") != 67):
            raise ValueError(name + ": native T1 unicast DHCPREQUEST semantics invalid")
        if name == "normal":
            renewed = group[5]
            if (not times[4] <= times[5] < Decimal("16")
                    or renewed.get("messageType") != "ack"
                    or renewed.get("clientMac") != mac
                    or renewed.get("xid") != renew.get("xid")
                    or renewed.get("yiaddr") != ADDRESS
                    or renewed.get("leaseSeconds") != 30
                    or renewed.get("renewSeconds") != 15
                    or renewed.get("rebindSeconds") != 26):
                raise ValueError("pinned server did not ACK the actual T1 unicast renewal")
        else:
            rebind = group[5]
            if (not Decimal("26") <= times[5] < Decimal("27")
                    or rebind.get("messageType") != "request"
                    or rebind.get("clientMac") != mac
                    or rebind.get("ethernetSourceMac") != mac
                    or rebind.get("ciaddr") != ADDRESS
                    or rebind.get("requestedIPv4") is not None
                    or rebind.get("serverIdentifier") is not None
                    or rebind.get("sourceIPv4") != ADDRESS
                    or rebind.get("destinationIPv4") != "255.255.255.255"
                    or rebind.get("xid") == renew.get("xid")):
                raise ValueError("unanswered native T1 did not cause real T2 broadcast request")
    # Real physical server/client NICs should see all six DHCP packets.
    # Challenger starts only at t=31 (simulation ends at t=28): it
    # can observe broadcast frames but cannot originate any DHCP.
    for name, group, own, other in (
        ("normal", upstream, upstream_owner, upstream_challenger),
        ("blackhole", blocked, blackhole_owner, blackhole_challenger),
    ):
        owner_frames = _observations(own, label=name + " owner eth0")
        other_frames = _observations(other, label=name + " dormant eth0")
        packet_sha = [p.get("dhcpPayloadSha256") for p in group]
        if [p.get("dhcpPayloadSha256") for p in owner_frames] != packet_sha:
            raise ValueError(name + ": native server/client Ethernet PCAPs disagree")
        # A third physical capture observes the initial broadcasts, not
        # T1 unicast (the switch forwards that only to the server port).
        # T2's broadcast SHOULD reach the dormant second host interface.
        expected = packet_sha[:4] + ([packet_sha[5]] if name == "blackhole" else [])
        if [p.get("dhcpPayloadSha256") for p in other_frames] != expected:
            raise ValueError(name + ": native switched T1/T2 L2 visibility mismatch")
    for name, scalars in (("normal", upstream_scalars),
                          ("blackhole", blackhole_scalars)):
        if (set(scalars) != KEYS or
                any(type(v) is not int or not 0 <= v <= 0xFFFFFFFF
                    for v in scalars.values())):
            raise ValueError(name + ": native T1/T2 IPv4 scalars missing")
        for phase in PHASES:
            _state(scalars, phase, "challenger", None)
            _state(scalars, phase, "client",
                   None if phase == "before" else ADDRESS)
    return {
        "status": "UNMODIFIED_NATIVE_INET_CLIENT_T1_RENEW_ACK_AND_T2_UNANSWERED_REQUEST_VERIFIED",
        "originalClientCodeUsed": True,
        "initialLeaseSeconds": 30,
        "t1Seconds": 15,
        "t2Seconds": 26,
        "t1UnicastToServer": SERVER_IP,
        "t1PositiveAckIPv4": ADDRESS,
        "t2AfterLostAckBroadcast": True,
        "ownerIPv4StillBoundThrough27Seconds": ADDRESS,
        "normalT2AcknowledgementProven": False,
        "leaseExpiryOrReallocationProvenByThisGate": False,
        "fullRfc2131ComplianceProven": False,
        "productBindingAuthorized": False,
        "rawNativeEthernetRecordersCompared": 6,
        "rawNativeHostInterfaceScalarFilesCompared": 2,
    }
