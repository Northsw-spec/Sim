package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimMqtt extends SimpleModule like IApp
{
    parameters:
        @class(SimMqtt);
        bool server = default(false);
        string serverAddress = default("");
        string localAddress;
        int localPort;
        int serverPort = default(1883);
        string clientId = default("");
        string topic = default("");
        string subscription = default("");
        string payload = default("");
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(TcpCommand/up);
        output socketOut @labels(TcpCommand/down);
}
