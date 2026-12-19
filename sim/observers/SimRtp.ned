package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimRtp extends SimpleModule like IApp
{
    parameters:
        @class(SimRtp);
        bool receiver = default(false);
        string receiverAddress = default("");
        string localAddress;
        int localPort;
        int receiverPort = default(5004);
        int packetCount = default(0);
        double startTime @unit(s) = default(1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
