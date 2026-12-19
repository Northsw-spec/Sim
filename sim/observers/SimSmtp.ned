package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimSmtp extends SimpleModule like IApp
{
    parameters:
        @class(SimSmtp);
        bool server = default(false);
        string serverAddress = default("");
        string localAddress;
        int localPort;
        int serverPort = default(25);
        string mailbox;
        string senderAddress = default("");
        string messageText = default("");
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(TcpCommand/up);
        output socketOut @labels(TcpCommand/down);
}
