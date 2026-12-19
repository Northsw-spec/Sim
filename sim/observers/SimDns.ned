package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimDns extends SimpleModule like IApp
{
    parameters:
        @class(SimDns);
        bool server = default(false);
        int listenPort = default(53);
        string recordName = default("");
        string recordAddress = default("");
        int recordTtl = default(60);
        string serverAddress = default("");
        int serverPort = default(53);
        string queryName = default("");
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
