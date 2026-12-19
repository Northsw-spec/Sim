package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimLdap extends SimpleModule like IApp
{
    parameters:
        @class(SimLdap);
        bool server = default(false);
        string serverAddress = default("");
        string localAddress;
        int localPort;
        int serverPort = default(389);
        string baseDn;
        string description = default("");
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(TcpCommand/up);
        output socketOut @labels(TcpCommand/down);
}
