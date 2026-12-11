package sim.observers;

import inet.applications.dhcp.DhcpServer;

// Isolated T1/T2 packet-loss research server, not a production server.
simple DhcpRenewalBlackholeServer extends DhcpServer
{
    parameters:
        @class(DhcpRenewalBlackholeServer);
}
