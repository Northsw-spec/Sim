package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimSnmp extends SimpleModule like IApp
{
    parameters:
        @class(SimSnmp);
        bool server = default(false);
        string systemName = default("");
        string serverAddress = default("");
        string objectId = default("1.3.6.1.2.1.1.5.0");
        int intervalSeconds = default(1);
        int samples = default(1);
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
