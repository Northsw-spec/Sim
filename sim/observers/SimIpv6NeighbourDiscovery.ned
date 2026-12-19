package sim.observers;

import inet.networklayer.icmpv6.Ipv6NeighbourDiscovery;

// Exposes INET's DAD entry point to the source-owned DHCPv6 client.
simple SimIpv6NeighbourDiscovery extends Ipv6NeighbourDiscovery
{
    parameters:
        @class(SimIpv6NeighbourDiscovery);
}
