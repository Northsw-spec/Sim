package sim.observers;

import inet.applications.dhcp.DhcpServer;

// Isolated one-address 30s server expiry research, not a production server.
simple LeaseReclaimDhcpServer extends DhcpServer
{
    parameters:
        @class(LeaseReclaimDhcpServer);
}
