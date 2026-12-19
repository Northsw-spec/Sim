package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

// Bounded, link-local DHCPv6 Information-request / Reply for DNS options.
simple SimDhcpv6Information extends SimpleModule like IApp
{
    parameters:
        @class(SimDhcpv6Information);
        string interfaceTableModule = default("^.interfaceTable");
        bool server = default(false);
        string dnsAddress = default("");
        bool requestDns = default(true);
        double startTime @unit(s) = default(4s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
        @display("i=block/app");
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
