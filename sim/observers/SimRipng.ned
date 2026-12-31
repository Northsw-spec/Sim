package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimRipng extends SimpleModule like IApp
{
    parameters:
        @class(SimRipng);
        string interfaceTableModule = default("^.interfaceTable");
        string routingTableModule;
        string mode = default("RIPng");
        int udpPort = default(521);
        xml ripConfig = default(xml("<config><interface metric='1'/></config>"));
        double startupTime @unit(s) = default(0s);
        double shutdownTime @unit(s) = default(1s);
        double updateInterval @unit(s) = default(30s);
        double routeExpiryTime @unit(s) = default(180s);
        double routePurgeTime @unit(s) = default(120s);
        double holdDownTime @unit(s) = default(0s);
        bool triggeredUpdate = default(true);
        double triggeredUpdateDelay @unit(s) = default(0.1s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
