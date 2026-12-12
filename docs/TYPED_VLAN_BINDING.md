# Versioned INET VLAN policy bridge

`network.layer2.vlan.policy@1` is a narrow, explicitly configured adapter
for INET 4.7.0 `VlanPolicyLayer` on EthernetSwitch and StandardHost. The
fact owns full per-device `inboundFilter`, `outboundFilter`, and optional
`outboundMapper` maps, with declared 802.1Q VLAN IDs and physical ethg ports.
Source fields are validated independently; no VLAN is inferred from layout or
module type, and all participating switches/hosts must declare policy.

The older `network.layer2.vlan@1` global-membership fact remains
**document-only** until a non-overlapping, verified membership-to-policy
semantics is established. This policy adapter is an INET-specific verified
configuration family, not general vendor-agnostic 802.1Q implementation.

Competing raw expert INI VLAN policy is rejected. A separate real-engine run
must observe a two-switch, host-to-host TCP transfer with original G3 scalar
expectations, and independently replay all raw motor evidence.

## Negativt realmotorkontrollfall

Den typade kontrollen `typed_vlan_bad_tag_document()` ändrar enbart
host-b:s utgående mappning/filter från VLAN 42 till VLAN 81 på samma
topologi och seed. INET-rubriken kräver faktisk otillräcklig TCP-leverans
och observation av paket som faller i switch-b:s ingressfilter.
Ett grönt positivt transfer-test får inte ensamt räknas som VLAN-bevis.
Råresultaten måste kunna spelas upp självständigt på samma commit.
