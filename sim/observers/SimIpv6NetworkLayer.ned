package sim.observers;

import inet.common.MessageDispatcher;
import inet.networklayer.configurator.contract.IIpv6NodeConfigurator;
import inet.networklayer.configurator.ipv6.Ipv6NodeConfigurator;
import inet.networklayer.contract.INetworkLayer;
import inet.networklayer.icmpv6.Icmpv6;
import inet.networklayer.ipv6.Ipv6;
import inet.networklayer.ipv6.Ipv6RoutingTable;

// Host-only IPv6 stack with INET neighbour discovery and a DHCPv6 DAD entry.
// Mobile IPv6, IPsec, MLD and router forwarding are outside this profile.
module SimIpv6NetworkLayer like INetworkLayer
{
    parameters:
        string interfaceTableModule;
        bool forwarding = default(false);
        bool multicastForwarding = default(false);
        *.forwarding = this.forwarding;
        *.multicastForwarding = this.multicastForwarding;
        *.interfaceTableModule = default(absPath(this.interfaceTableModule));
        *.routingTableModule = default(absPath(".routingTable"));
        *.ipv6NeighbourDiscoveryModule = default(absPath(".neighbourDiscovery"));
        *.icmpv6Module = default(absPath(".icmpv6"));
        *.mipv6Module = "";
        *.mldModule = "";
    gates:
        input ifIn @labels(INetworkHeader);
        output ifOut @labels(INetworkHeader);
        input transportIn @labels(Ipv6ControlInfo/down);
        output transportOut @labels(Ipv6ControlInfo/up);
    submodules:
        configurator: <default("Ipv6NodeConfigurator")> like IIpv6NodeConfigurator if typename != "";
        routingTable: Ipv6RoutingTable;
        up: MessageDispatcher;
        lp: MessageDispatcher;
        icmpv6: Icmpv6;
        neighbourDiscovery: SimIpv6NeighbourDiscovery;
        ipv6: Ipv6;
    connections allowunconnected:
        transportIn --> up.in++;
        transportOut <-- up.out++;
        up.out++ --> lp.in++;
        up.in++ <-- lp.out++;
        up.out++ --> icmpv6.transportIn;
        up.in++ <-- icmpv6.transportOut;
        icmpv6.ipv6Out --> lp.in++;
        icmpv6.ipv6In <-- lp.out++;
        lp.out++ --> ipv6.transportIn;
        lp.in++ <-- ipv6.transportOut;
        neighbourDiscovery.ipv6Out --> ipv6.ndIn;
        neighbourDiscovery.ipv6In <-- ipv6.ndOut;
        ipv6.queueOut --> ifOut;
        ipv6.queueIn <-- ifIn;
}
