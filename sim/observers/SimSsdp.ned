package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimSsdp extends SimpleModule like IApp
{
    parameters:
        @class(SimSsdp);
        string interfaceTableModule = default("^.interfaceTable");
        string interfaceName;
        string target;
        int mxSeconds = default(2);
        int descriptionPort = default(80);
        string localAddress;
        bool responder;
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
