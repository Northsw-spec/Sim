package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimBfd extends SimpleModule like IApp
{
    parameters:
        @class(SimBfd);
        string peerAddress;
        int discriminator;
        int intervalMs = default(300);
        int detectMultiplier = default(3);
        int silenceAt = default(0);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
