package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimBfd extends SimpleModule like IApp
{
    parameters:
        @class(SimBfd);
        string peerAddress;
        int discriminator;
        int intervalMs;
        int multiplier;
        int pauseSecond;
        int resumeSecond;
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
