# INET 4.7.0 IPv4 UDP egress ACL

**Status** The adapter is implemented in PR #7. Native verification requires the exact-HEAD pinned workflow and independent packet replay. Check [PR #7](https://github.com/Northsw-spec/Sim/pull/7/checks) for the applicable result.

## Source and scope

`network.security.ipv4.egress-acl@1` is owned by one INET Router. It specifies one UDP destination port, a discard action and a bypass default. Explicit source-host and destination-host references identify two StandardHosts directly connected to distinct enabled Ethernet interfaces on that Router. Each interface has one explicit usable IPv4 address. The two subnets must differ. The adapter checks the compiled link endpoints and rejects conflicting raw configuration or NAT on the same Router.

INET 4.7.0's IPv4 network layer can enable its IPsec module. Its post-routing hook evaluates outbound security policies in order. The adapter enables that module and creates an outbound DISCARD policy matching the source address, destination address, UDP and destination port, followed by an outbound BYPASS policy. An inbound BYPASS policy preserves delivery to the Router itself. INET uses the packet source as LocalAddress and destination as RemoteAddress for this hook. The rule applies router-wide to matching egress traffic, including locally generated traffic. It is not an interface-bound ingress ACL.

See the pinned [IPsec implementation](https://github.com/inet-framework/inet/blob/v4.7.0/src/inet/networklayer/ipsec/IPsec.cc), [policy database](https://github.com/inet-framework/inet/blob/v4.7.0/src/inet/networklayer/ipsec/SecurityPolicyDatabase.cc) and [IPv4 network layer](https://github.com/inet-framework/inet/blob/v4.7.0/src/inet/networklayer/ipv4/Ipv4NetworkLayer.ned). The source oracle independently constructs the ordered XML expected from the renderer. The existing IPv4 adapter supplies address configuration.

## Native proof

The deny case requires a valid UDP request at router ingress, no matching request at egress, no echo reply and a native IPsec discard counter. The permit case changes the destination port and requires the request at both interfaces and the matching reply. The no-policy control removes only the ACL fact from the denied traffic profile and requires delivery. The coverage auditor replays hash-bound original PCAP captures and checks the reviewed source and native assertions.

The profile does not cover ordered multi-rule ACLs, ingress policies, interface selection, TCP, stateful inspection, IPsec cryptography, NAT composition or general vendor/RFC fidelity. Capture comparisons do not establish packet-object identity.
