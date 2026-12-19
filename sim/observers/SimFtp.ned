package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimFtp extends SimpleModule like IApp
{
    parameters:
        @class(SimFtp);
        bool server = default(false);
        string serverAddress = default("");
        string localAddress;
        int localPort;
        int dataPort;
        int serverPort = default(21);
        string path;
        int bodyBytes = default(0);
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(TcpCommand/up);
        output socketOut @labels(TcpCommand/down);
}
