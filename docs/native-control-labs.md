# Native control-plane labs

Open LLDP, LACP or VRRP in YadiLab and choose **Kör i INET**.
The local clock and buttons remain browser previews. Each native request
starts at zero, submits an isolated NetworkDocument v3 via POST /api/runs
and uses the standard Sim extension builder, pinned opp_run, INET library,
result archive and independent evidence verifier. A missing engine cannot
produce native results. The source workspace is unchanged.

SimControlPort is a Sim-owned OMNeT++ module. Its INET Packet objects
carry BytesChunk Ethernet frames over inet.node.ethernet.Eth100M.
This is a control-plane model, with no PHY preamble, FCS, MAC contention,
bridge learning, IP forwarding or application traffic. The derived cables
use 100 Mbps regardless of the workspace link rate.

* LLDP uses locally assigned chassis and port TLVs, 30 s transmit interval,
  120 s lifetime and optional TTL-zero withdrawal. The run ends at 125 s.
* LACP uses fast periodic actor/partner exchange, active and passive modes,
  reflected identities and keys, synchronization and 3 s partner expiry.
  The UI groups collecting ports by system/key pairs. No data hashing.
* IPv4 VRRPv3 uses VRID 1, non-owner priorities, a 1 s advertisement interval,
  preemption and priority-zero departure. A single shared segment is modeled
  by one direct copy per receiver (2–16 participants), without VLAN filtering.
  The virtual address belongs to the isolated exercise only.

LACP and VRRP runs last 12 s. Selected faults start at 6 s. Counters are
read from the exact digest-bound scalar file via GET /api/runs/{id}/control-ports.
TX for VRRP counts per-recipient copies. The native run status verifies
the archived execution, not protocol conformance or a successful repair.
