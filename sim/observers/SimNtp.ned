package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimNtp extends SimpleModule like IApp
{
    parameters:
        @class(SimNtp);
        bool server = default(false);
        int offsetMs = default(0);
        bool respond = default(true);
        string serverAddress = default("");
        int samples = default(1);
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
