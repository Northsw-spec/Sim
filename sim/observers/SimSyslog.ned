package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimSyslog extends SimpleModule like IApp
{
    parameters:
        @class(SimSyslog);
        bool server = default(false);
        int maxSeverity = default(7);
        string serverAddress = default("");
        string senderAddress = default("");
        string messageText = default("");
        int facility = default(16);
        int severity = default(5);
        int messageCount = default(1);
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
