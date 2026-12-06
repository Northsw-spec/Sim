# Strict typed STP/RSTP engine adapter

`network.layer2.stp.instance@1` is an explicit switch-owned protocol fact. Only
`protocol="rstp"` on the version-pinned INET `EthernetSwitch` NED is currently
bound. The adapter lowers that fact to the physical switch's `hasStp=true`
and `spanningTreeProtocol="Rstp"` NED parameters. It does **not** implement
STP, discover the forwarding topology, or infer VLAN behavior.

An INET version mismatch, unsupported STP variant, non-switch owner,
multiple competing facts, or conflicting raw NED/INI settings is rejected.
All forwarding states are independently observed by the compiled
`StpResultRecorder` C++ extension and must be replay-verifiable from a real
motor run. Older v1 source fixtures remain archival, never treated as proof
of typed-v3 execution.
