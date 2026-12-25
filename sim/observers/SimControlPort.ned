package sim.observers;

// One endpoint per physical port, or one participant per VRRP LAN.
// VRRP uses a point-to-point fanout for the single multicast segment.
simple SimControlPort
{
    parameters:
        int protocol;
        int systemId;
        int portId;
        string chassisId = default("");
        string portName = default("");
        bool activeMode = default(true);
        int actorKey = default(1);
        int routerIp = default(0);
        int virtualIp = default(0);
        int routerPriority = default(100);
        bool preempt = default(true);
        int failure = default(0); // 1 silence, 2 withdrawal, 3 disconnected
        @class(SimControlPort);
    gates:
        inout ethg[];
}
