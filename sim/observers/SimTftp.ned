package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimTftp extends SimpleModule like IApp
{
    parameters:
        @class(SimTftp);
        bool server = default(false);
        string serverAddress = default("");
        string fileName;
        string fileText = default("");
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
