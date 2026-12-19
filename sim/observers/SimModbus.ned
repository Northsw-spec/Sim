package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimModbus extends SimpleModule like IApp
{
    parameters:
        @class(SimModbus);
        bool server = default(false);
        string serverAddress = default("");
        string localAddress;
        int localPort;
        int serverPort = default(502);
        int registerAddress;
        string registerValues = default("");
        int quantity = default(1);
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(TcpCommand/up);
        output socketOut @labels(TcpCommand/down);
}
