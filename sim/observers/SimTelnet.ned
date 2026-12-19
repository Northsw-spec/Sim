package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimTelnet extends SimpleModule like IApp
{
    parameters:
        @class(SimTelnet);
        bool server = default(false);
        string serverAddress = default("");
        string localAddress;
        int localPort;
        int serverPort = default(23);
        string banner = default("");
        string lineText = default("");
        bool remoteEcho = default(false);
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(TcpCommand/up);
        output socketOut @labels(TcpCommand/down);
}
