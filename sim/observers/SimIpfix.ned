package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimIpfix extends SimpleModule like IApp
{
    parameters:
        @class(SimIpfix);
        string peerAddress;
        bool collector;
        int domainId = default(1);
        bool sendTemplate = default(true);
        int probeCount = default(5);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
