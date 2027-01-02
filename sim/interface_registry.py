"""Product composition. No document can supply adapter registrations."""
from .interface_contracts import PhysicalPortContract
from .inet_wlan_interface_binding import WLAN_CONTRACT

LOGICAL = (WLAN_CONTRACT,)

INET_VERSION = "4.7.0"

PHYSICAL_PORTS: tuple[PhysicalPortContract, ...] = (
    PhysicalPortContract(
        id="inet-4.7.0-ethernet-ethg-v1", inet_version=INET_VERSION,
        module_types=frozenset({
            "sim.observers.SimControlPort",
            "inet.node.inet.StandardHost",
            "inet.node.inet.Router",
            "inet.node.inet.MulticastRouter",
            "inet.node.ospfv2.OspfRouter",
            "inet.node.ospfv3.Ospfv3Router",
            "inet.node.ethernet.EthernetSwitch",
            # INET 4.7.0 AccessPoint owns an actual ethg[] NED gate.
            # A verified product bridge must establish its radio->LAN path;
            # this is NOT a WLAN cable or a wireless physical port mapping.
            "inet.node.wireless.AccessPoint",
        }),
        gate="ethg", media_kind="network.ethernet",
        inet_interface_prefix="eth",
        # Eth100M and Eth1G are exercised by the pinned IPv4/VLAN/OSPF
        # and RSTP native scenario matrix. An INET channel type that merely
        # exists in the source inventory has no automatic Ethernet approval.
        channel_types=frozenset({
            "inet.node.ethernet.Eth100M",
            "inet.node.ethernet.Eth1G",
        }),
    ),
    PhysicalPortContract(
        id="inet-4.7.0-ppp-pppg-v1", inet_version=INET_VERSION,
        module_types=frozenset({
            "inet.node.inet.StandardHost",
            "inet.node.inet.Router",
            "inet.node.ospfv2.OspfRouter",
        }),
        gate="pppg", media_kind="network.ppp",
        inet_interface_prefix="ppp",
        channel_types=frozenset({"inet.common.Cable"}),
        required_channel_parameters=(
            ("datarate", "quantity"),
            ("delay", "duration"),
        ),
    ),
    PhysicalPortContract(
        id="inet-4.7.0-ethernet-hub-ethg-v1", inet_version=INET_VERSION,
        # EthernetHub is a physical-layer WireJunction, not an IPv4 host.
        # Its NED ethg[] vector is directly source-reviewed; native ICMP
        # through two hub ports must be proven independently.
        module_types=frozenset({"inet.node.ethernet.EthernetHub"}),
        gate="ethg", media_kind="network.ethernet",
        inet_interface_prefix="",
        channel_types=frozenset({
            "inet.node.ethernet.Eth100M",
            "inet.node.ethernet.Eth1G",
        }),
    ),
)
