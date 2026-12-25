package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimVxlan extends SimpleModule like IApp
{
    parameters:
        @class(SimVxlan);
        string peerAddress;
        string tenantAddress;
        string targetAddress;
        int vni;
        bool initiate;
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
