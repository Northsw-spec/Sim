"""Fail-closed proof of actual two-StandardHost DHCP collision.

Synthetic cases exercise the oracle only. Native claims require the runner to
verify exact pinned source topology, three real Ethernet PCAP recorder files,
two real host interface tables, engine identity, and evidence SHA provenance.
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
PREFIX = "dhcpTwoHost."
PHASES = ("before", "ownerBound", "after")
HOSTS = ("client", "challenger")
FIELDS = ("unassigned", "address", "netmask")
KEYS = frozenset(PREFIX + phase + "." + host + "." + field
                 for phase in PHASES for host in HOSTS for field in FIELDS)
_NAME = re.compile(r"SimNetwork_[A-Za-z0-9_]{1,90}\Z")
_NUMBER = re.compile(r"(?:0|[1-9][0-9]{0,9})(?:\.[0-9]{1,16})?(?:[eE]\+?[0-9]{1,2})?\Z")
MAX_SCALAR_BYTES = 2 * 1024 * 1024


def parse_two_host_native_scalars(raw: bytes, *, network: str) -> dict[str, int]:
    if (type(raw) is not bytes or not 1 <= len(raw) <= MAX_SCALAR_BYTES
            or not isinstance(network, str) or _NAME.fullmatch(network) is None):
        raise ValueError("unapproved native two-host scalar document")
    try:
        lines = raw.decode("utf-8", "strict").splitlines()
    except UnicodeDecodeError as error:
        raise ValueError("native two-host .sca is not UTF-8") from error
    observed: dict[str, int] = {}
    module = network + ".dhcpTwoHostAddressProbe"
    for line in lines:
        if not line.startswith("scalar "):
            continue
        try:
            cols = shlex.split(line)
        except ValueError as error:
            raise ValueError("malformed two-host scalar") from error
        if len(cols) != 4:
            raise ValueError("malformed two-host scalar columns")
        _, owner, key, value = cols
        if key not in KEYS:
            continue
        if owner != module:
            raise ValueError("native two-host scalar has wrong module owner")
        if key in observed or _NUMBER.fullmatch(value) is None:
            raise ValueError("duplicate or malformed native two-host scalar")
        try:
            numeric = Decimal(value)
        except InvalidOperation as error:
            raise ValueError("invalid native two-host scalar numeric") from error
        if not numeric.is_finite() or numeric != int(numeric) or numeric > 0xFFFFFFFF:
            raise ValueError("native two-host scalar is not a uint32")
        observed[key] = int(numeric)
    if set(observed) != KEYS:
        raise ValueError("incomplete two-host native interface table samples")
    return dict(sorted(observed.items()))


def _state(scalars: Mapping[str, int], phase: str, host: str,
           address: str | None) -> None:
    prefix = PREFIX + phase + "." + host + "."
    expected = 0 if address is None else int(ipaddress.IPv4Address(address))
    if (scalars[prefix + "address"] != expected
            or scalars[prefix + "unassigned"] != (1 if address is None else 0)
            or (address is not None
                and scalars[prefix + "netmask"] != int(ipaddress.IPv4Address(MASK)))):
        raise ValueError("native two-host interface address conflict/unassigned state missing")


def _client_exchange(observations: list[dict[str, Any]], mac: str,
                     *, second: bool, accepted: bool) -> None:
    group = [p for p in observations if p.get("clientMac") == mac]
    expected = ["discover", "offer", "request", "ack"] if accepted else ["discover"]
    if [p.get("messageType") for p in group] != expected:
        raise ValueError("native two-host per-client DHCP packet sequence mismatch")
    initial = group[0]
    if (initial.get("requestedIPv4") != (ADDRESS if second else None)
            or initial.get("ethernetSourceMac") != mac
            or initial.get("ciaddr") != "0.0.0.0"
            or initial.get("sourceIPv4") != "0.0.0.0"
            or initial.get("sourceUdpPort") != 68
            or initial.get("destinationUdpPort") != 67):
        raise ValueError("native two-host client packet did not originate on its interface")
    if accepted:
        offer, request, ack = group[1:]
        if (offer.get("yiaddr") != ADDRESS
                or request.get("requestedIPv4") != ADDRESS
                or request.get("clientMac") != mac
                or ack.get("yiaddr") != ADDRESS
                or ack.get("clientMac") != mac
                or ack.get("leaseSeconds") != 30
                or ack.get("subnetMask") != MASK
                or any(p.get("serverIdentifier") != SERVER_IP for p in group[1:])
                or initial.get("xid") != offer.get("xid")
                or request.get("xid") != ack.get("xid")):
            raise ValueError("native two-host initial DHCP lease is not proven")


def verify_native_dhcp_two_physical_hosts(
    original_server: Mapping[str, Any],
    guarded_server: Mapping[str, Any],
    original_owner: Mapping[str, Any],
    guarded_owner: Mapping[str, Any],
    original_challenger: Mapping[str, Any],
    guarded_challenger: Mapping[str, Any],
    original_scalars: Mapping[str, int],
    guarded_scalars: Mapping[str, int],
) -> dict[str, Any]:
    original = _observations(original_server, label="two-host original server")
    guarded = _observations(guarded_server, label="two-host guarded server")
    if ([p.get("messageType") for p in original] !=
            ["discover", "offer", "request", "ack",
             "discover", "offer", "request", "ack"]
            or [p.get("messageType") for p in guarded] !=
            ["discover", "offer", "request", "ack", "discover"]):
        raise ValueError("real two-host server packet sequence mismatch")
    owner, claimant = original[0].get("clientMac"), original[4].get("clientMac")
    if (not isinstance(owner, str) or not isinstance(claimant, str)
            or owner == claimant
            or any(p.get("clientMac") != owner for p in original[:4])
            or any(p.get("clientMac") != claimant for p in original[4:])
            or any(p.get("clientMac") != owner for p in guarded[:4])
            or guarded[4].get("clientMac") != claimant):
        raise ValueError("two native hosts do not have distinct BOOTP interface identities")
    for idx, baseline in enumerate(guarded):
        packet = original[idx]
        semantic = ("dhcpPayloadSha256", "clientMac", "xid", "messageType",
                    "requestedIPv4", "ciaddr", "yiaddr", "serverIdentifier",
                    "ipv4ChecksumValid", "udpChecksumStatus")
        if any(packet.get(key) != baseline.get(key) for key in semantic):
            raise ValueError("two-host original/guarded source packets changed")
    for label, obs in (("original", original), ("guarded", guarded)):
        timestamps = [Decimal(str(p["timeSeconds"])) for p in obs]
        if (timestamps != sorted(timestamps) or timestamps[4] <= timestamps[3]
                or timestamps[4] < Decimal("2")
                or any(p.get("ipv4ChecksumValid") is not True
                       or p.get("udpChecksumStatus") != "VALID" for p in obs)):
            raise ValueError(label + ": two-host native order/checksums incorrect")
    # Verify a real DHCP client exchange for both sets of physically
    # connected Ethernet host ports and for the shared server port.
    original_own = _observations(original_owner, label="original owner eth0")
    guarded_own = _observations(guarded_owner, label="guarded owner eth0")
    original_alt = _observations(original_challenger, label="original challenger eth0")
    guarded_alt = _observations(guarded_challenger, label="guarded challenger eth0")
    for original_host, protected_host, mac, second in (
        (original_own, guarded_own, owner, False),
        (original_alt, guarded_alt, claimant, True),
    ):
        _client_exchange(original_host, mac, second=second, accepted=True)
        _client_exchange(protected_host, mac, second=second, accepted=not second)
        original_server_packets = [p for p in original if p["clientMac"] == mac]
        guarded_server_packets = [p for p in guarded if p["clientMac"] == mac]
        for host_packets, server_packets in (
            (original_host, original_server_packets),
            (protected_host, guarded_server_packets),
        ):
            own_packets = [p for p in host_packets if p.get("clientMac") == mac]
            if [p.get("dhcpPayloadSha256") for p in own_packets] != [
                    p.get("dhcpPayloadSha256") for p in server_packets]:
                raise ValueError("two independent physical Ethernet recorders disagree")
    for group, mac, allowed in ((original, owner, True), (original, claimant, True),
                                (guarded, owner, True), (guarded, claimant, False)):
        _client_exchange(group, mac, second=(mac == claimant), accepted=allowed)
    if (set(original_scalars) != KEYS or set(guarded_scalars) != KEYS
            or any(type(x) is not int or x < 0 or x > 0xFFFFFFFF
                   for data in (original_scalars, guarded_scalars)
                   for x in data.values())):
        raise ValueError("incomplete independent native host IPv4 interface table proof")
    for data in (original_scalars, guarded_scalars):
        _state(data, "before", "client", None)
        _state(data, "before", "challenger", None)
        _state(data, "ownerBound", "client", ADDRESS)
        _state(data, "ownerBound", "challenger", None)
        _state(data, "after", "client", ADDRESS)
    _state(original_scalars, "after", "challenger", ADDRESS)
    _state(guarded_scalars, "after", "challenger", None)
    return {
        "status": "TWO_REAL_INET_HOSTS_SAME_IPV4_NATIVE_COLLISION_AND_RESEARCH_GUARD_VERIFIED",
        "ownerClientMac": owner,
        "challengerClientMac": claimant,
        "upstreamOriginalClientIpv4": ADDRESS,
        "upstreamSecondHostIpv4": ADDRESS,
        "guardedOriginalClientIpv4": ADDRESS,
        "guardedSecondHostUnassigned": True,
        "independentHostInterfaceTablesObserved": True,
        "twoIndependentHostPcapRecordersCompared": True,
        "upstreamServerLeaseMapAfterCollisionProven": False,
        "macSpoofingDefendedProven": False,
        "completeRfc2131ComplianceProven": False,
        "productDhcpBindingAuthorized": False,
    }

def verify_native_dhcp_second_free_lease(
    upstream_server: Mapping[str, Any],
    guarded_server: Mapping[str, Any],
    upstream_owner: Mapping[str, Any],
    guarded_owner: Mapping[str, Any],
    upstream_challenger: Mapping[str, Any],
    guarded_challenger: Mapping[str, Any],
    upstream_scalars: Mapping[str, int],
    guarded_scalars: Mapping[str, int],
) -> dict[str, Any]:
    """Two *physical* hosts must receive .100 and .101 from BOTH servers.

    The challenger runs the untouched native INET DhcpClient and sends
    initial DHCPDISCOVER without Option 50. A research server that merely
    drops all second-client traffic fails this independent positive control.
    """
    captures = {
        "upstream": {
            "server": _observations(upstream_server, label="legit upstream server"),
            "client": _observations(upstream_owner, label="legit upstream owner"),
            "challenger": _observations(upstream_challenger, label="legit upstream challenger"),
            "scalars": upstream_scalars,
        },
        "guarded": {
            "server": _observations(guarded_server, label="legit guarded server"),
            "client": _observations(guarded_owner, label="legit guarded owner"),
            "challenger": _observations(guarded_challenger, label="legit guarded challenger"),
            "scalars": guarded_scalars,
        },
    }
    sequence = ["discover", "offer", "request", "ack"] * 2
    first = captures["upstream"]["server"]
    guarded = captures["guarded"]["server"]
    if ([packet.get("messageType") for packet in first] != sequence
            or [packet.get("messageType") for packet in guarded] != sequence):
        raise ValueError("legitimate second-host native DHCP DORA sequence missing")
    owner_mac, challenger_mac = first[0].get("clientMac"), first[4].get("clientMac")
    if (not isinstance(owner_mac, str) or not isinstance(challenger_mac, str)
            or owner_mac == challenger_mac):
        raise ValueError("legitimate native second host is not a distinct identity")
    # Guard should preserve upstream's *entire* unmodified client/server
    # exchange; comparing only SHA ignores cached decoded-field tampering.
    comparison_fields = (
        "dhcpPayloadSha256", "clientMac", "xid", "messageType",
        "requestedIPv4", "ciaddr", "yiaddr", "serverIdentifier",
        "sourceIPv4", "destinationIPv4", "sourceUdpPort",
        "destinationUdpPort", "ethernetSourceMac", "ethernetDestinationMac",
        "ipv4ChecksumValid", "udpChecksumStatus", "leaseSeconds", "subnetMask",
    )
    for before, after in zip(first, guarded):
        if any(before.get(field) != after.get(field)
               for field in comparison_fields):
            raise ValueError("legitimate original and guarded DHCP bytes/fields differ")
    for label, case in captures.items():
        packets = case["server"]
        times = [Decimal(str(packet["timeSeconds"])) for packet in packets]
        if (times != sorted(times) or times[4] <= times[3]
                or times[4] < Decimal("2")
                or times[-1] > Decimal("3")):
            raise ValueError(label + ": legitimate DHCP native timing invalid")
        if any(packet.get("ipv4ChecksumValid") is not True
               or packet.get("udpChecksumStatus") != "VALID" for packet in packets):
            raise ValueError(label + ": legitimate DHCP checksums invalid")
        for host, mac, ipv4, begin in (
            ("client", owner_mac, ADDRESS, 0),
            ("challenger", challenger_mac, "192.0.2.101", 4),
        ):
            exchange = packets[begin:begin + 4]
            discover, offer, request, ack = exchange
            if (any(packet.get("clientMac") != mac for packet in exchange)
                    or discover.get("requestedIPv4") is not None
                    or discover.get("ciaddr") != "0.0.0.0"
                    or discover.get("sourceIPv4") != "0.0.0.0"
                    or discover.get("ethernetSourceMac") != mac
                    or discover.get("sourceUdpPort") != 68
                    or discover.get("destinationUdpPort") != 67
                    or offer.get("yiaddr") != ipv4
                    or request.get("requestedIPv4") != ipv4
                    or request.get("ethernetSourceMac") != mac
                    or ack.get("yiaddr") != ipv4
                    or ack.get("leaseSeconds") != 30
                    or ack.get("subnetMask") != MASK
                    or any(packet.get("serverIdentifier") != SERVER_IP
                           for packet in exchange[1:])
                    or discover.get("xid") != offer.get("xid")
                    or request.get("xid") != ack.get("xid")):
                raise ValueError(label + ": legitimate DHCP lease/state contradiction")
            physical = [packet for packet in case[host]
                        if packet.get("clientMac") == mac]
            if [packet.get("dhcpPayloadSha256") for packet in physical] != [
                    packet.get("dhcpPayloadSha256") for packet in exchange]:
                raise ValueError(label + ": legitimate DHCP physical PCAP mismatch")
        native = case["scalars"]
        if (set(native) != KEYS
                or any(type(value) is not int or
                       not 0 <= value <= 0xFFFFFFFF
                       for value in native.values())):
            raise ValueError(label + ": invalid native two-host IPv4 scalar record")
        for phase in ("before",):
            _state(native, phase, "client", None)
            _state(native, phase, "challenger", None)
        _state(native, "ownerBound", "client", ADDRESS)
        _state(native, "ownerBound", "challenger", None)
        _state(native, "after", "client", ADDRESS)
        _state(native, "after", "challenger", "192.0.2.101")
    return {
        "status": "TWO_REAL_INET_HOSTS_DISTINCT_FREE_LEASES_NATIVE_VERIFIED",
        "upstreamFirstIpv4": ADDRESS,
        "upstreamSecondIpv4": "192.0.2.101",
        "guardedFirstIpv4": ADDRESS,
        "guardedSecondIpv4": "192.0.2.101",
        "firstClientNativeMac": owner_mac,
        "secondClientNativeMac": challenger_mac,
        "physicalPcapRecordersCompared": 6,
        "bothRealHostInterfaceTablesVerified": True,
        "nonConflictingSecondClientBlocked": False,
        "fullRfc2131ComplianceProven": False,
        "productBindingAuthorized": False,
    }
