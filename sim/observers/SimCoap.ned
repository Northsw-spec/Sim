package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimCoap extends SimpleModule like IApp
{
    parameters:
        @class(SimCoap);
        bool server = default(false);
        string serverAddress = default("");
        string localAddress;
        int localPort;
        int serverPort = default(5683);
        string path;
        string resourceText = default("");
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
