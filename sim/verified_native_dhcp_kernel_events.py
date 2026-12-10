"""Independent, bounded original Cmdenv kernel-event proof for DHCP research.

Checks native OMNeT++ Event #/t/module dispatch banners on both sides of
Ethernet for DHCP DORA, and distinguishes missing-server/no-offer control.
This does not decode raw DHCP packet bytes, inspect lease table contents, or
admit a product-level DHCP GraphBindingContract.
"""
from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
import re
from typing import Any

MAX_NATIVE_LOG_BYTES = 12 * 1024 * 1024
_KINDS = frozenset({"DHCPDISCOVER", "DHCPOFFER", "DHCPREQUEST", "DHCPACK"})
_EVENT = re.compile(
    r"^\*\* Event #(?P<event>[1-9][0-9]*)  t=(?P<time>(?:0|[1-9][0-9]*)(?:\.[0-9]+)?)"
    r"  on (?P<packet>DHCPDISCOVER|DHCPOFFER|DHCPREQUEST|DHCPACK|ping[0-9]+-reply)"
    r" \((?P<packet_type>inet::Packet|inet::physicallayer::EthernetSignal)\)"
    r"  in (?P<module>[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*(?:\[[0-9]+\])?)*)"
    r" \((?P<module_type>[A-Za-z][A-Za-z0-9_:]*), id=[0-9]+\)(?:\s|$)"
)
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,80}\Z")


@dataclass(frozen=True)
class _Event:
    number: int
    time: Decimal
    packet: str
    packet_type: str
    module: str
    module_type: str


def verify_native_dhcp_kernel_events(
    log_raw: bytes, *, network: str, server: str, client: str,
    no_offer: bool, maximum_time: str = "14",
) -> dict[str, Any]:
    """Verify native event delivery, not plausible INET printout fragments.

    Call only on the exact original SHA-256 verified run.log. The upstream
    test runner must independently hash run.log and replay manifest/.sca.
    """
    if not isinstance(log_raw, bytes) or len(log_raw) > MAX_NATIVE_LOG_BYTES:
        raise ValueError("native DHCP run.log must be original bounded bytes")
    if any(not _NAME.fullmatch(name) for name in (network, server, client)):
        raise ValueError("native DHCP module names must be fixed NED identifiers")
    if type(no_offer) is not bool:
        raise ValueError("DHCP control must explicitly choose no-offer")
    try:
        limit = Decimal(maximum_time)
        if not limit.is_finite() or limit <= 0:
            raise ValueError("bad native DHCP simulation horizon")
        log = log_raw.decode("utf-8", "strict")
    except (UnicodeDecodeError, InvalidOperation) as error:
        raise ValueError("malformed original native DHCP kernel log") from error
    events: list[_Event] = []
    prior_number = 0
    prior_time = Decimal("0")
    for line in log.splitlines():
        if not line.startswith("** Event #"):
            continue
        # All DHCP and ping-reply kernel banners must be parseable. Other
        # Event banners are irrelevant and ignored, not used as evidence.
        if not ("  on DHCP" in line or re.search(r"  on ping[0-9]+-reply", line)):
            continue
        m = _EVENT.match(line)
        if m is None:
            raise ValueError("unparseable DHCP/ICMP native kernel banner")
        number, instant = int(m["event"]), Decimal(m["time"])
        if number <= prior_number or instant < prior_time or instant > limit:
            raise ValueError("native DHCP kernel events are not monotone/bounded")
        prior_number, prior_time = number, instant
        events.append(_Event(
            number, instant, m["packet"], m["packet_type"],
            m["module"], m["module_type"],
        ))

    def single(stage: str, packet: str, owner: str, module_type: str,
               packet_type: str = "inet::Packet") -> tuple[str, _Event]:
        expected = network + "." + owner
        matches = [e for e in events if (e.packet, e.module, e.module_type, e.packet_type)
                   == (packet, expected, module_type, packet_type)]
        if len(matches) != 1:
            raise ValueError("native DHCP stage missing/duplicated: " + stage)
        return stage, matches[0]

    expected = [
        single("discover-outbound-udp", "DHCPDISCOVER", client + ".udp", "Udp"),
        single("discover-inbound-mac", "DHCPDISCOVER", server + ".eth[0].mac",
               "EthernetMacPhy", "inet::physicallayer::EthernetSignal"),
    ]
    if no_offer:
        if any(e.packet in {"DHCPOFFER", "DHCPREQUEST", "DHCPACK"}
               or e.module == network + "." + server + ".app[0]"
               or e.packet.endswith("-reply") for e in events):
            raise ValueError("no-offer control contained a DHCP response, request or ping reply")
    else:
        expected.extend([
            single("discover-server-app", "DHCPDISCOVER", server + ".app[0]", "DhcpServer"),
            single("offer-server-udp", "DHCPOFFER", server + ".udp", "Udp"),
            single("offer-inbound-mac", "DHCPOFFER", client + ".eth[0].mac",
                   "EthernetMacPhy", "inet::physicallayer::EthernetSignal"),
            single("offer-client-app", "DHCPOFFER", client + ".app[0]", "DhcpClient"),
            single("request-client-udp", "DHCPREQUEST", client + ".udp", "Udp"),
            single("request-inbound-mac", "DHCPREQUEST", server + ".eth[0].mac",
                   "EthernetMacPhy", "inet::physicallayer::EthernetSignal"),
            single("request-server-app", "DHCPREQUEST", server + ".app[0]", "DhcpServer"),
            single("ack-server-udp", "DHCPACK", server + ".udp", "Udp"),
            single("ack-inbound-mac", "DHCPACK", client + ".eth[0].mac",
                   "EthernetMacPhy", "inet::physicallayer::EthernetSignal"),
            single("ack-client-app", "DHCPACK", client + ".app[0]", "DhcpClient"),
            single("ping-reply-client-app", "ping0-reply", client + ".app[1]", "PingApp"),
        ])
    previous: _Event | None = None
    summary = []
    for stage, e in expected:
        if previous is not None and (e.number <= previous.number or e.time < previous.time):
            raise ValueError("native DHCP packet transit/ack ordering contradicted")
        # A real Ethernet PHY is a different timed event from source UDP.
        # If both times are equal, no on-wire delay was demonstrated.
        if stage in {"discover-inbound-mac", "offer-inbound-mac",
                     "request-inbound-mac", "ack-inbound-mac"}:
            if previous is None or e.time <= previous.time:
                raise ValueError("DHCP Ethernet hop has no measured positive transit time")
        summary.append({"stage": stage, "nativeEventNumber": e.number,
                        "simTimeSeconds": str(e.time), "module": e.module,
                        "nativeModuleType": e.module_type})
        previous = e
    return {
        "kind": "pinned-omnetpp-cmdenv-kernel-event-banners",
        "control": "server-unavailable" if no_offer else "dhcp-dora",
        "observedDhcpKernelEvents": sum(e.packet in _KINDS for e in events),
        "checkedStages": summary,
        "wirePayloadDecoded": False,
        "actualInterfaceAddressMeasured": False,
    }
