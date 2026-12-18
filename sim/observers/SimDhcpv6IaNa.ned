package sim.observers;

import inet.common.SimpleModule;
import inet.applications.contract.IApp;

simple SimDhcpv6IaNa extends SimpleModule like IApp
{
    parameters:
        @class(SimDhcpv6IaNa);
        string interfaceTableModule = default("^.interfaceTable");
        bool server = default(false);
        bool respond = default(true);
        bool manageLease = default(false);
        bool answerRenew = default(true);
        bool answerRebind = default(true);
        string address = default("");
        int iaid = default(1);
        int t1 = default(30);
        int t2 = default(45);
        int preferredLifetime = default(60);
        int validLifetime = default(90);
        double startTime @unit(s) = default(4s);
        @lifecycleSupport;
        double stopOperationExtraTime @unit(s) = default(-1s);
        double stopOperationTimeout @unit(s) = default(2s);
    gates:
        input socketIn @labels(UdpCommand/up);
        output socketOut @labels(UdpCommand/down);
}
