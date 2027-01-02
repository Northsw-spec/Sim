"""Single versioned semantic-to-INET binding registry.

New protocol support must enter through an explicit adapter that owns its
fact kinds and observes real-engine acceptance separately. Discovery of
upstream NED declarations never grants an executable protocol binding.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
import json
from typing import Any, Callable, Mapping, Sequence

from .domain import DocumentError
from .engine_ir import (
    EngineIR,
)
from .inet_ipv4_binding import (
    BINDING_ID as IPV4_BINDING_ID,
    ETHERNET_NODE_TYPES, INET_VERSION, CONFIGURATOR,
    has_configurator_config,
)


# Protocol-neutral v3: adapters own fact families and emit engine configuration.
# The central graph validator does not branch on protocol types.
from .inet_ipv4_binding import project_v3_ipv4_to_ir, source_ipv4_ini_contract
from .inet_arp_binding import (
    BINDING_ID as ARP_BINDING_ID, KINDS as ARP_KINDS, PATHS as ARP_PATHS,
    HOST as ARP_HOST, ROUTER as ARP_ROUTER,
    project_v3_arp_to_ir, source_arp_settings,
)
from .inet_igmp_binding import (
    BINDING_ID as IGMP_BINDING_ID, KINDS as IGMP_KINDS, PATHS as IGMP_PATHS,
    HOST as IGMP_HOST, ROUTER as IGMP_ROUTER, MULTICAST_ROUTER as IGMP_MULTICAST_ROUTER,
    project_v3_igmp_to_ir, source_igmp_settings,
)
from .inet_eigrp_binding import (
    BINDING_ID as EIGRP_BINDING_ID, KINDS as EIGRP_KINDS, PATHS as EIGRP_PATHS,
    ROUTER as EIGRP_ROUTER, project_v3_eigrp_to_ir, source_eigrp_settings,
)
from .inet_aodv_binding import (
    BINDING_ID as AODV_BINDING_ID, KIND as AODV_KIND,
    project_v3_aodv, source_aodv_apps,
)
from .inet_manet_binding import (
    BINDING_ID as MANET_BINDING_ID, KINDS as MANET_KINDS, NODE_TYPES as MANET_NODE_TYPES,
    project_v3_manet, source_manet_settings,
)
from .inet_pim_binding import (
    BINDING_ID as PIM_BINDING_ID, KINDS as PIM_KINDS, CLAIMS as PIM_CLAIMS,
    MULTICAST_ROUTER as PIM_ROUTER, project_v3_pim_to_ir, source_pim_settings,
)
from .inet_ipv4_nat_binding import (
    BINDING_ID as IPV4_NAT_BINDING_ID, KIND as IPV4_NAT_KIND,
    ROUTER as IPV4_NAT_ROUTER, SETTING_PATH as IPV4_NAT_SETTING_PATH,
    project_v3_ipv4_nat_to_ir, source_ipv4_nat_ini_contract,
)
from .inet_ipv4_acl_binding import (
    BINDING_ID as IPV4_ACL_ID, KIND as IPV4_ACL_KIND, ROUTER as IPV4_ACL_ROUTER,
    ENABLE as IPV4_ACL_ENABLE, CONFIG as IPV4_ACL_CONFIG,
    project_v3_ipv4_acl, source_ipv4_acl_settings,
)
from .inet_ipv6_binding import (BINDING_ID as IPV6_BINDING_ID, CONFIGURATOR as IPV6_CONFIG,
                                POLICY as IPV6_POLICY, project_v3_ipv6_to_ir,
                                source_ipv6_ini_contract)
from .inet_icmpv6_binding import (BINDING_ID as ICMPV6_BINDING_ID,
                                  project_v3_icmpv6_to_ir, source_icmpv6_app_contract)
from .inet_icmp_traffic_binding import (BINDING_ID as ICMP_BINDING_ID,
                                      KIND as ICMP_KIND, VERSION as ICMP_VERSION,
                                      normalize_legacy_native_root_icmp,
                                      project_v3_icmp_to_ir, source_icmp_app_contract,
                                      source_icmp_native_root_app_contract,
                                      source_icmp_native_root_manifest)
from .inet_ospfv2_binding import (BINDING_ID as OSPF_BINDING_ID,
                                KINDS as OSPF_KINDS,
                                COMPOSITION_GUARDS as OSPF_COMPOSITION_GUARDS,
                                project_v3_ospfv2_to_ir,
                                source_ospfv2_ini_contract)
from .inet_ospfv3_binding import (
    BINDING_ID as OSPFV3_BINDING_ID, KINDS as OSPFV3_KINDS,
    ROUTER as OSPFV3_ROUTER, ROUTING_CONFIG as OSPFV3_ROUTING_CONFIG,
    INTERFACE_CONFIG as OSPFV3_INTERFACE_CONFIG, CHECKSUM_MODE as OSPFV3_CHECKSUM_MODE,
    project_v3_ospfv3_to_ir, source_ospfv3_ini_contract,
)
from .inet_mrp_binding import (BINDING_ID as MRP_BINDING_ID, KIND as MRP_KIND,
                               PATHS as MRP_PATHS, SWITCH as MRP_SWITCH,
                               project_v3_mrp_to_ir, source_mrp_node_contract, source_mrp_settings)
from .inet_stp_binding import (BINDING_ID as STP_BINDING_ID,
                               project_v3_stp_to_ir, source_stp_node_contract)
from .inet_vlan_binding import (BINDING_ID as VLAN_BINDING_ID,
                                project_v3_vlan_to_ir, source_vlan_ini_contract)
from .inet_udp_multicast_binding import (
    BINDING_ID as UDP_MULTICAST_BINDING_ID, KINDS as UDP_MULTICAST_KINDS,
    project_v3_udp_multicast, source_udp_multicast_apps,
)
from .inet_udp_echo_binding import (BINDING_ID as UDP_ECHO_BINDING_ID,
                                   KINDS as UDP_ECHO_KINDS, project_v3_udp_echo_to_ir,
                                   source_udp_app_contract)
from .inet_tcp_echo_binding import (BINDING_ID as TCP_ECHO_BINDING_ID,
                                   KINDS as TCP_ECHO_KINDS, project_v3_tcp_session_to_ir,
                                   source_tcp_app_contract)
from .inet_sctp_binding import (
    BINDING_ID as SCTP_BINDING_ID, KINDS as SCTP_KINDS,
    project_v3_sctp_to_ir, source_sctp_apps, source_sctp_settings,
)
from .inet_dhcpv6_binding import (
    BINDING_ID as DHCPV6_ID, KINDS as DHCPV6_KINDS, PRODUCT_TYPES as DHCPV6_TYPES,
    project_v3_dhcpv6, source_dhcpv6_apps,
)
from .inet_dhcpv6_na_binding import (
    BINDING_ID as DHCPV6_NA_ID, KINDS as DHCPV6_NA_KINDS, PRODUCT_TYPES as DHCPV6_NA_TYPES,
    project_v3_dhcpv6_na, source_na_apps, source_na_settings,
)
from .inet_dhcp_binding import (
    BINDING_ID as DHCP_BINDING_ID, KINDS as DHCP_KINDS,
    PRODUCT_NED_TYPES as DHCP_PRODUCT_TYPES, project_v3_dhcp_to_ir,
    source_dhcp_app_contract,
)
from .inet_snmp_binding import (
    BINDING_ID as SNMP_BINDING_ID, KINDS as SNMP_KINDS, PRODUCT_TYPES as SNMP_PRODUCT_TYPES,
    project_v3_snmp_to_ir, source_snmp_apps, source_snmp_settings,
)
from .inet_syslog_binding import (
    BINDING_ID as SYSLOG_BINDING_ID, KINDS as SYSLOG_KINDS, PRODUCT_TYPES as SYSLOG_PRODUCT_TYPES,
    project_v3_syslog_to_ir, source_syslog_apps, source_syslog_settings,
)
from .inet_control_binding import (
    BINDING_ID as CONTROL_BINDING_ID, KINDS as CONTROL_KINDS,
    MODULE as CONTROL_MODULE, PARAMETERS as CONTROL_PARAMETERS,
    PRODUCT_TYPES as CONTROL_PRODUCT_TYPES,
    project_v3_control_to_ir, source_control_settings,
)
from .inet_bfd_binding import (
    BINDING_ID as BFD_BINDING_ID, KINDS as BFD_KINDS, PRODUCT_TYPES as BFD_PRODUCT_TYPES,
    project_v3_bfd_to_ir, source_bfd_apps, source_bfd_settings,
)
from .inet_ipfix_binding import (
    BINDING_ID as IPFIX_BINDING_ID, KINDS as IPFIX_KINDS, PRODUCT_TYPES as IPFIX_PRODUCT_TYPES,
    project_v3_ipfix_to_ir, source_ipfix_apps, source_ipfix_settings,
)
from .inet_vxlan_binding import (
    BINDING_ID as VXLAN_BINDING_ID, KINDS as VXLAN_KINDS, PRODUCT_TYPES as VXLAN_PRODUCT_TYPES,
    project_v3_vxlan_to_ir, source_vxlan_apps, source_vxlan_settings,
)
from .inet_ntp_binding import (
    BINDING_ID as NTP_BINDING_ID, KINDS as NTP_KINDS, PRODUCT_TYPES as NTP_PRODUCT_TYPES,
    project_v3_ntp_to_ir, source_ntp_apps, source_ntp_settings,
)
from .inet_tftp_binding import (
    BINDING_ID as TFTP_BINDING_ID, KINDS as TFTP_KINDS, PRODUCT_TYPES as TFTP_PRODUCT_TYPES,
    project_v3_tftp_to_ir, source_tftp_apps, source_tftp_settings,
)
from .inet_dns_binding import (
    BINDING_ID as DNS_BINDING_ID, KINDS as DNS_KINDS, PRODUCT_TYPES as DNS_PRODUCT_TYPES,
    project_v3_dns_to_ir, source_dns_apps, source_dns_settings,
)
from .inet_bgpv4_binding import (
    BINDING_ID as BGPV4_BINDING_ID, KINDS as BGPV4_KINDS,
    project_v3_bgpv4_to_ir, source_bgp_ini_contract, source_bgp_node_contract,
)
from .inet_ripv2_binding import (
    BINDING_ID as RIP_BINDING_ID, RIPNG_BINDING_ID, RIPV2_KINDS, RIPNG_KINDS,
    RIPNG_INSTANCE, project_v3_ripv2_to_ir, project_v3_ripng_to_ir,
    source_ripv2_ini_contract, source_ripv2_node_contract,
    source_ripng_ini_contract, source_ripng_node_contract, source_ripng_apps,
)
from .inet_link_failure_binding import (
    BINDING_ID as LINK_FAILURE_BINDING_ID,
    FACT_KIND as LINK_FAILURE_KIND,
    RECOVERY_KIND as LINK_RECOVERY_KIND,
    SCENARIO_TYPE as SCENARIO_MANAGER_NED,
    project_v3_link_failure_to_ir, source_link_transition_ini_contract,
)

from .inet_wlan_infrastructure_binding import (
    BINDING_ID as WLAN_BINDING_ID, CLAIMS as WLAN_CLAIMS, KINDS as WLAN_KINDS,
    project_wlan_infrastructure, source_wlan_infrastructure_settings,
)
from .inet_wireless_boundary import (
    SCALAR_MEDIUM as WLAN_SCALAR_MEDIUM,
    WIRELESS_NODES as WLAN_SOURCE_NODES,
    validate_wireless_source,
)

from .protocol_contracts import (
    GraphBindingContract, plan_graph_bindings as _plan_graph_bindings,
    describe_protocol_capabilities as _describe_protocol_capabilities,
    validate_registered_source_contracts as _validate_registered_source_contracts,
)
from .protocol_projection import (
    lower_protocol_graph, _strict_ir_equal, _require_exact_json_tree,
    _freeze_source_expectation, _verify_node_source_effects,
    _assert_adapter_effects,
)

GRAPH_BINDINGS = (
    GraphBindingContract(
        id=WLAN_BINDING_ID, inet_version=INET_VERSION,
        kinds=WLAN_KINDS, renderer=project_wlan_infrastructure,
        setting_claims=WLAN_CLAIMS,
        setting_source_contract=source_wlan_infrastructure_settings,
        allowed_setting_scopes=frozenset({"module"}),
        source_node_types=WLAN_SOURCE_NODES | {WLAN_SCALAR_MEDIUM},
        source_validator=validate_wireless_source,
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=IPV4_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({"network.ipv4.address@1", "network.ipv4.static-route@1"}),
        renderer=project_v3_ipv4_to_ir,
        setting_claims=frozenset({"config", "addStaticRoutes", "assignAddresses",
                                  "addManualRoutes",
                                  "ipv4.configurator.networkConfiguratorModule",
                                  "cmdenv-express-mode"}),
        scoped_setting_types=tuple((key, CONFIGURATOR) for key in
                                   ("config", "addStaticRoutes", "assignAddresses", "addManualRoutes")),
        setting_source_contract=source_ipv4_ini_contract,
        activation_node_types=frozenset({CONFIGURATOR}),
        allowed_setting_scopes=frozenset({"module", "global"}),
    ),
    GraphBindingContract(
        id=ARP_BINDING_ID, inet_version=INET_VERSION, kinds=ARP_KINDS,
        renderer=project_v3_arp_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=ARP_PATHS, setting_source_contract=source_arp_settings,
        allowed_setting_scopes=frozenset({"module"}),
        allowed_setting_node_types=frozenset({ARP_HOST, ARP_ROUTER}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=IGMP_BINDING_ID, inet_version=INET_VERSION, kinds=IGMP_KINDS,
        renderer=project_v3_igmp_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=IGMP_PATHS, setting_source_contract=source_igmp_settings,
        allowed_setting_scopes=frozenset({"module"}),
        allowed_setting_node_types=frozenset({IGMP_HOST, IGMP_ROUTER, IGMP_MULTICAST_ROUTER}),
    ),
    GraphBindingContract(
        id=EIGRP_BINDING_ID, inet_version=INET_VERSION, kinds=EIGRP_KINDS,
        renderer=project_v3_eigrp_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=EIGRP_PATHS, setting_source_contract=source_eigrp_settings,
        allowed_setting_scopes=frozenset({"module"}),
        allowed_setting_node_types=frozenset({EIGRP_ROUTER}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=PIM_BINDING_ID, inet_version=INET_VERSION, kinds=PIM_KINDS,
        renderer=project_v3_pim_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=PIM_CLAIMS, setting_source_contract=source_pim_settings,
        allowed_setting_scopes=frozenset({"module"}),
        allowed_setting_node_types=frozenset({PIM_ROUTER}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=IPV4_ACL_ID, inet_version=INET_VERSION,
        kinds=frozenset({IPV4_ACL_KIND}), renderer=project_v3_ipv4_acl,
        requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({IPV4_ACL_ENABLE, IPV4_ACL_CONFIG}),
        setting_source_contract=source_ipv4_acl_settings,
        allowed_setting_scopes=frozenset({"module"}),
        allowed_setting_node_types=frozenset({IPV4_ACL_ROUTER}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=IPV4_NAT_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({IPV4_NAT_KIND}),
        renderer=project_v3_ipv4_nat_to_ir,
        requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({IPV4_NAT_SETTING_PATH}),
        setting_source_contract=source_ipv4_nat_ini_contract,
        allowed_setting_scopes=frozenset({"module"}),
        allowed_setting_node_types=frozenset({IPV4_NAT_ROUTER}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=IPV6_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({"network.ipv6.address@1", "network.ipv6.static-route@1",
                         "network.ipv6.router-advertisement@1", "network.ipv6.slaac-client@1",
                         "network.ipv6.link-local@1"}),
        renderer=project_v3_ipv6_to_ir,
        setting_claims=frozenset(IPV6_POLICY) | frozenset({
            "config", "hasIpv6", "ipv6.configurator.networkConfiguratorModule"}),
        scoped_setting_types=(tuple((key, IPV6_CONFIG) for key in
                                    (*IPV6_POLICY, "config"))
                              + (("hasIpv6", frozenset({"inet.node.inet.StandardHost", "inet.node.inet.Router"})),)),
        setting_source_contract=source_ipv6_ini_contract,
        allowed_setting_scopes=frozenset({"module"}),
        activation_node_types=frozenset({IPV6_CONFIG}),
    ),
    GraphBindingContract(
        id=ICMPV6_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({"network.traffic.icmpv6@1"}), renderer=project_v3_icmpv6_to_ir,
        requires=frozenset({IPV6_BINDING_ID}),
        setting_claims=frozenset({"numApps"}), setting_prefixes=frozenset({"app["}),
        emits_host_apps=True, app_source_contract=source_icmpv6_app_contract,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=DHCPV6_ID, inet_version=INET_VERSION, kinds=DHCPV6_KINDS,
        renderer=project_v3_dhcpv6, requires=frozenset({IPV6_BINDING_ID}),
        setting_claims=frozenset({"numApps"}),
        setting_prefixes=frozenset({"app["}), emits_host_apps=True,
        app_source_contract=source_dhcpv6_apps,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
        product_types=DHCPV6_TYPES,
    ),
    GraphBindingContract(
        id=DHCPV6_NA_ID, inet_version=INET_VERSION, kinds=DHCPV6_NA_KINDS,
        renderer=project_v3_dhcpv6_na, requires=frozenset({IPV6_BINDING_ID}),
        setting_claims=frozenset({"numApps", "ipv6.typename"}),
        setting_prefixes=frozenset({"app["}), emits_host_apps=True,
        app_source_contract=source_na_apps, setting_source_contract=source_na_settings,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
        product_types=DHCPV6_NA_TYPES,
    ),
    GraphBindingContract(
        id=DHCP_BINDING_ID, inet_version=INET_VERSION,
        kinds=DHCP_KINDS,
        renderer=project_v3_dhcp_to_ir,
        requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}),
        setting_prefixes=frozenset({"app["}),
        emits_host_apps=True,
        app_source_contract=source_dhcp_app_contract,
        allowed_setting_scopes=frozenset({"module"}),
        module_targets_must_own_facts=True,
        product_types=DHCP_PRODUCT_TYPES,
    ),
    GraphBindingContract(
        id=SNMP_BINDING_ID, inet_version=INET_VERSION, kinds=SNMP_KINDS,
        renderer=project_v3_snmp_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}), setting_prefixes=frozenset({"app["}),
        emits_host_apps=True, app_source_contract=source_snmp_apps,
        setting_source_contract=source_snmp_settings,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
        product_types=SNMP_PRODUCT_TYPES,
    ),
    GraphBindingContract(
        id=SYSLOG_BINDING_ID, inet_version=INET_VERSION, kinds=SYSLOG_KINDS,
        renderer=project_v3_syslog_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}), setting_prefixes=frozenset({"app["}),
        emits_host_apps=True, app_source_contract=source_syslog_apps,
        setting_source_contract=source_syslog_settings,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
        product_types=SYSLOG_PRODUCT_TYPES,
    ),
    GraphBindingContract(
        id=CONTROL_BINDING_ID, inet_version=INET_VERSION, kinds=CONTROL_KINDS,
        renderer=project_v3_control_to_ir,
        setting_claims=CONTROL_PARAMETERS, setting_source_contract=source_control_settings,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
        activation_node_types=frozenset({CONTROL_MODULE}), product_types=CONTROL_PRODUCT_TYPES,
    ),
    GraphBindingContract(
        id=BFD_BINDING_ID, inet_version=INET_VERSION, kinds=BFD_KINDS,
        renderer=project_v3_bfd_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}), setting_prefixes=frozenset({"app["}),
        emits_host_apps=True, app_source_contract=source_bfd_apps,
        setting_source_contract=source_bfd_settings,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
        product_types=BFD_PRODUCT_TYPES,
    ),
    GraphBindingContract(
        id=IPFIX_BINDING_ID, inet_version=INET_VERSION, kinds=IPFIX_KINDS,
        renderer=project_v3_ipfix_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}), setting_prefixes=frozenset({"app["}),
        emits_host_apps=True, app_source_contract=source_ipfix_apps,
        setting_source_contract=source_ipfix_settings,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
        product_types=IPFIX_PRODUCT_TYPES,
    ),
    GraphBindingContract(
        id=VXLAN_BINDING_ID, inet_version=INET_VERSION, kinds=VXLAN_KINDS,
        renderer=project_v3_vxlan_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}), setting_prefixes=frozenset({"app["}),
        emits_host_apps=True, app_source_contract=source_vxlan_apps,
        setting_source_contract=source_vxlan_settings,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
        product_types=VXLAN_PRODUCT_TYPES,
    ),
    GraphBindingContract(
        id=NTP_BINDING_ID, inet_version=INET_VERSION, kinds=NTP_KINDS,
        renderer=project_v3_ntp_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}), setting_prefixes=frozenset({"app["}),
        emits_host_apps=True, app_source_contract=source_ntp_apps,
        setting_source_contract=source_ntp_settings,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
        product_types=NTP_PRODUCT_TYPES,
    ),
    GraphBindingContract(
        id=TFTP_BINDING_ID, inet_version=INET_VERSION, kinds=TFTP_KINDS,
        renderer=project_v3_tftp_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}), setting_prefixes=frozenset({"app["}),
        emits_host_apps=True, app_source_contract=source_tftp_apps,
        setting_source_contract=source_tftp_settings,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
        product_types=TFTP_PRODUCT_TYPES,
    ),
    GraphBindingContract(
        id=DNS_BINDING_ID, inet_version=INET_VERSION, kinds=DNS_KINDS,
        renderer=project_v3_dns_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}), setting_prefixes=frozenset({"app["}),
        emits_host_apps=True, app_source_contract=source_dns_apps,
        setting_source_contract=source_dns_settings,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
        product_types=DNS_PRODUCT_TYPES,
    ),
    GraphBindingContract(
        id=BGPV4_BINDING_ID, inet_version=INET_VERSION, kinds=BGPV4_KINDS,
        renderer=project_v3_bgpv4_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({
            "bgp.bgpConfig", "bgp.routerId", "bgp.connectRetryTime", "bgp.holdTime",
            "bgp.keepAliveTime", "bgp.startDelay", "bgp.ExternalPeerStartDelayOffset",
        }),
        node_parameter_claims=frozenset({"hasBgp"}),
        node_source_contract=source_bgp_node_contract,
        setting_source_contract=source_bgp_ini_contract,
        allowed_setting_scopes=frozenset({"module"}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=RIP_BINDING_ID, inet_version=INET_VERSION, kinds=RIPV2_KINDS,
        renderer=project_v3_ripv2_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({
            "rip.mode", "rip.udpPort", "rip.ripConfig", "rip.startupTime",
            "rip.updateInterval", "rip.routeExpiryTime", "rip.routePurgeTime",
            "rip.holdDownTime", "rip.triggeredUpdate", "rip.triggeredUpdateDelay",
        }),
        node_parameter_claims=frozenset({"hasRip"}),
        node_source_contract=source_ripv2_node_contract,
        setting_source_contract=source_ripv2_ini_contract,
        allowed_setting_scopes=frozenset({"module"}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=AODV_BINDING_ID, inet_version=INET_VERSION, kinds=frozenset({AODV_KIND}),
        renderer=project_v3_aodv, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}), setting_prefixes=frozenset({"app["}),
        emits_host_apps=True, app_source_contract=source_aodv_apps,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=MANET_BINDING_ID, inet_version=INET_VERSION, kinds=MANET_KINDS,
        renderer=project_v3_manet, requires=frozenset({IPV4_BINDING_ID}),
        setting_prefixes=frozenset({"gpsr.", "dsdv."}),
        setting_source_contract=source_manet_settings,
        activation_node_types=MANET_NODE_TYPES,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=RIPNG_BINDING_ID, inet_version=INET_VERSION, kinds=RIPNG_KINDS,
        renderer=project_v3_ripng_to_ir, requires=frozenset({IPV6_BINDING_ID}),
        setting_claims=frozenset({"numApps", "udp.checksumMode"}),
        setting_prefixes=frozenset({"app["}),
        node_parameter_claims=frozenset({"hasUdp"}),
        product_types=frozenset({"sim.observers.SimRipng"}),
        node_source_contract=source_ripng_node_contract,
        setting_source_contract=source_ripng_ini_contract,
        emits_host_apps=True,
        host_app_fact_kinds=frozenset({RIPNG_INSTANCE + "@1"}),
        app_source_contract=source_ripng_apps,
        allowed_setting_scopes=frozenset({"module"}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=ICMP_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({"network.traffic.icmp@2"}),
        renderer=project_v3_icmp_to_ir,
        native_root_app_kinds=frozenset({ICMP_KIND + "@" + str(ICMP_VERSION)}),
        native_root_app_source_contract=source_icmp_native_root_app_contract,
        native_root_app_manifest_contract=source_icmp_native_root_manifest,
        native_root_legacy_fields=frozenset({"icmpProbe", "icmpProbes"}),
        native_root_legacy_normalizer=normalize_legacy_native_root_icmp,
        requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}),
        setting_prefixes=frozenset({"app["}),
        emits_host_apps=True,
        app_source_contract=source_icmp_app_contract,
        allowed_setting_scopes=frozenset({"module", "native-root-module"}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=OSPF_BINDING_ID, inet_version=INET_VERSION,
        kinds=OSPF_KINDS, renderer=project_v3_ospfv2_to_ir,
        requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"ospf.ospfConfig"}),
        setting_source_contract=source_ospfv2_ini_contract,
        allowed_setting_scopes=frozenset({"pattern"}),
        allowed_setting_patterns=frozenset({"**"}),
        composition_guards=OSPF_COMPOSITION_GUARDS,
    ),
    GraphBindingContract(
        id=OSPFV3_BINDING_ID, inet_version=INET_VERSION,
        kinds=OSPFV3_KINDS, renderer=project_v3_ospfv3_to_ir,
        requires=frozenset({IPV6_BINDING_ID}),
        setting_claims=frozenset({OSPFV3_ROUTING_CONFIG, OSPFV3_INTERFACE_CONFIG,
                                  OSPFV3_CHECKSUM_MODE}),
        setting_source_contract=source_ospfv3_ini_contract,
        allowed_setting_scopes=frozenset({"module"}),
        allowed_setting_node_types=frozenset({OSPFV3_ROUTER}),
        module_targets_must_own_facts=True,
        activation_node_types=frozenset({OSPFV3_ROUTER}),
    ),
    GraphBindingContract(
        id=MRP_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({MRP_KIND + "@1"}), renderer=project_v3_mrp_to_ir,
        product_types=frozenset({"sim.observers.SimMrpRelay"}),
        node_parameter_claims=frozenset({"hasMrp"}),
        node_source_contract=source_mrp_node_contract,
        setting_claims=MRP_PATHS, setting_source_contract=source_mrp_settings,
        allowed_setting_scopes=frozenset({"module"}),
        allowed_setting_node_types=frozenset({MRP_SWITCH}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=STP_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({"network.layer2.stp.instance@1"}),
        renderer=project_v3_stp_to_ir,
        node_parameter_claims=frozenset({"hasStp", "spanningTreeProtocol"}),
        node_source_contract=source_stp_node_contract,
    ),
    GraphBindingContract(
        id=VLAN_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({"network.layer2.vlan.policy@1"}),
        renderer=project_v3_vlan_to_ir,
        setting_prefixes=frozenset({"bridging.vlanPolicy."}),
        setting_source_contract=source_vlan_ini_contract,
        allowed_setting_scopes=frozenset({"module"}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=UDP_MULTICAST_BINDING_ID, inet_version=INET_VERSION, kinds=UDP_MULTICAST_KINDS,
        renderer=project_v3_udp_multicast, requires=frozenset({IPV4_BINDING_ID, IGMP_BINDING_ID}),
        setting_claims=frozenset({"numApps"}), setting_prefixes=frozenset({"app["}),
        emits_host_apps=True, app_source_contract=source_udp_multicast_apps,
        allowed_setting_scopes=frozenset({"module"}), module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=UDP_ECHO_BINDING_ID, inet_version=INET_VERSION,
        kinds=UDP_ECHO_KINDS,
        renderer=project_v3_udp_echo_to_ir,
        requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}),
        setting_prefixes=frozenset({"app["}),
        emits_host_apps=True,
        app_source_contract=source_udp_app_contract,
        allowed_setting_scopes=frozenset({"module"}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=LINK_FAILURE_BINDING_ID, inet_version=INET_VERSION,
        kinds=frozenset({LINK_FAILURE_KIND, LINK_RECOVERY_KIND}),
        renderer=project_v3_link_failure_to_ir,
        setting_claims=frozenset({"script"}),
        setting_source_contract=source_link_transition_ini_contract,
        allowed_setting_scopes=frozenset({"module"}),
        allowed_setting_node_types=frozenset({SCENARIO_MANAGER_NED}),
    ),
    GraphBindingContract(
        id=TCP_ECHO_BINDING_ID, inet_version=INET_VERSION,
        kinds=TCP_ECHO_KINDS,
        renderer=project_v3_tcp_session_to_ir,
        requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"numApps"}),
        setting_prefixes=frozenset({"app["}),
        emits_host_apps=True,
        app_source_contract=source_tcp_app_contract,
        allowed_setting_scopes=frozenset({"module"}),
        module_targets_must_own_facts=True,
    ),
    GraphBindingContract(
        id=SCTP_BINDING_ID, inet_version=INET_VERSION, kinds=SCTP_KINDS,
        renderer=project_v3_sctp_to_ir, requires=frozenset({IPV4_BINDING_ID}),
        setting_claims=frozenset({"hasSctp", "numApps"}),
        setting_prefixes=frozenset({"app["}), emits_host_apps=True,
        app_source_contract=source_sctp_apps, setting_source_contract=source_sctp_settings,
        allowed_setting_scopes=frozenset({"module"}),
        allowed_setting_node_types=frozenset({"inet.node.inet.StandardHost"}),
        module_targets_must_own_facts=True,
    ),

)



def plan_graph_bindings(
    document: Mapping[str, Any],
    bindings: Sequence[GraphBindingContract] = GRAPH_BINDINGS,
) -> tuple[GraphBindingContract, ...]:
    """Plan versioned protocol dependencies, validating all registered effects."""
    return _plan_graph_bindings(document, bindings)


def normalize_legacy_v3_source(
    document: Any,
    inventory: Mapping[str, Any] | None,
    *,
    bindings: Sequence[GraphBindingContract] | None = None,
) -> Any:
    """Normalize adapter-owned historical v3 fields before strict validation.

    The registry chooses one versioned owner from declared aliases. The
    adapter performs the semantic conversion and its source oracle validates
    the resulting typed claim. This dispatcher permits changes only inside
    nativeRoot's owned aliases and newly produced applications field.
    """
    if not isinstance(document, Mapping):
        return document
    simulation = document.get("simulation")
    root = simulation.get("nativeRoot") if isinstance(simulation, Mapping) else None
    if not isinstance(root, Mapping):
        return document

    registrations = tuple(GRAPH_BINDINGS if bindings is None else bindings)
    for item in registrations:
        if (type(item) is not GraphBindingContract
                or type(item.native_root_legacy_fields) is not frozenset
                or any(type(field) is not str or not field
                       for field in item.native_root_legacy_fields)):
            raise DocumentError(
                "INVALID_BINDING_REGISTRY",
                "native-root compatibility aliases require a valid frozen adapter declaration",
            )
    present_aliases = {
        field for item in registrations
        for field in item.native_root_legacy_fields
        if field in root
    }
    if not present_aliases:
        return document

    # Validate the complete adapter registry, including dormant compatibility
    # declarations, before allowing any source transformation.
    _plan_graph_bindings({"facts": []}, registrations)
    owners = [item for item in registrations
              if present_aliases.issubset(item.native_root_legacy_fields)]
    if len(owners) != 1:
        raise DocumentError(
            "NOT_SEMANTICALLY_BOUND",
            "legacy native-root application fields require one versioned adapter owner",
        )
    owner = owners[0]
    if (not isinstance(inventory, Mapping)
            or not isinstance(inventory.get("inet"), Mapping)
            or inventory["inet"].get("version") != owner.inet_version):
        raise DocumentError(
            "UNSUPPORTED_BINDING",
            owner.id + " legacy native-root compatibility requires INET " + owner.inet_version,
        )
    if (owner.native_root_legacy_normalizer is None
            or owner.native_root_app_source_contract is None):
        raise DocumentError(
            "INVALID_BINDING_REGISTRY",
            owner.id + " has no complete versioned native-root compatibility contract",
        )
    from .json_contract import check_json_complexity
    try:
        check_json_complexity(document)
    except ValueError as error:
        raise DocumentError("RESOURCE_LIMIT", str(error)) from error
    try:
        normalized = owner.native_root_legacy_normalizer(
            deepcopy(dict(document)), deepcopy(inventory),
        )
    except DocumentError:
        raise
    except Exception as error:
        raise DocumentError(
            "INVALID_BINDING_EXECUTION",
            owner.id + " legacy source normalizer failed: " + type(error).__name__,
        ) from error

    if not isinstance(normalized, Mapping):
        raise DocumentError("INVALID_BINDING_EXECUTION",
                            owner.id + " legacy source normalizer did not return a document")
    migrated_simulation = normalized.get("simulation")
    migrated_root = (migrated_simulation.get("nativeRoot")
                     if isinstance(migrated_simulation, Mapping) else None)
    expected_root_keys = (set(root) - present_aliases) | {"applications"}
    if (not isinstance(migrated_root, Mapping)
            or set(normalized) != set(document)
            or not isinstance(migrated_simulation, Mapping)
            or set(migrated_simulation) != set(simulation)
            or set(migrated_root) != expected_root_keys
            or any(not _strict_ir_equal(document[key], normalized[key])
                   for key in document if key != "simulation")
            or any(not _strict_ir_equal(simulation[key], migrated_simulation[key])
                   for key in simulation if key != "nativeRoot")
            or any(not _strict_ir_equal(root[key], migrated_root[key])
                   for key in root if key not in present_aliases)
            or not isinstance(migrated_root.get("applications"), list)
            or not migrated_root["applications"]):
        raise DocumentError(
            "INVALID_BINDING_EXECUTION",
            owner.id + " legacy source normalizer changed unowned document content",
        )

    owned_kinds = owner.native_root_app_kinds
    for application in migrated_root["applications"]:
        kind = application.get("kind") if isinstance(application, Mapping) else None
        version = application.get("kindVersion") if isinstance(application, Mapping) else None
        if (not isinstance(kind, str)
                or type(version) is not int
                or kind + "@" + str(version) not in owned_kinds):
            raise DocumentError(
                "NOT_SEMANTICALLY_BOUND",
                owner.id + " normalizer emitted an unowned native-root application",
            )
    # Re-run the independent source oracle after generic mutation checks. The
    # normalizer cannot grant itself executable authority by returning claims.
    try:
        owner.native_root_app_source_contract(deepcopy(normalized), deepcopy(inventory))
    except DocumentError:
        raise
    except Exception as error:
        raise DocumentError(
            "INVALID_BINDING_EXECUTION",
            owner.id + " native-root source oracle failed: " + type(error).__name__,
        ) from error
    return deepcopy(dict(normalized))


def describe_graph_capabilities(
    bindings: Sequence[GraphBindingContract] = GRAPH_BINDINGS,
) -> list[dict[str, Any]]:
    """Stable machine-readable source capability catalogue, not native proof."""
    return _describe_protocol_capabilities(bindings)


def validate_source_contracts(
    plan: EngineIR, inventory: Mapping[str, Any],
    bindings: Sequence[GraphBindingContract] = GRAPH_BINDINGS,
) -> None:
    """Apply registered model-specific source constraints deterministically."""
    _validate_registered_source_contracts(plan, inventory, bindings)


def project_v3_network(
    document: dict[str, Any], plan: EngineIR, inventory: Mapping[str, Any],
    *, bindings: Sequence[GraphBindingContract] | None = None,
) -> EngineIR:
    """Compatibility facade: validation and protocol-neutral v3 lowering."""
    if bindings is None:
        bindings = GRAPH_BINDINGS
    # Typed v3 source facts must replace unowned INET configurator XML.
    # This constraint belongs to the IPv4 registration, not to the
    # protocol-neutral engine projection.
    if not document["facts"] and any(
        has_configurator_config(
            [n.stable_fingerprint() for n in plan.nodes],
            [s.stable_fingerprint() for s in plan.settings], item.identity)
        for item in plan.nodes if item.ned_type == CONFIGURATOR
    ):
        raise DocumentError("NOT_SEMANTICALLY_BOUND",
                            "legacy network XML requires typed network facts")
    return lower_protocol_graph(document, plan, inventory, bindings=bindings)
