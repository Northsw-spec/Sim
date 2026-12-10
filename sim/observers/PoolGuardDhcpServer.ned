package sim.observers;

import inet.applications.dhcp.DhcpServer;

// Narrow research-only protection for requested IPv4 outside DHCP pool.
simple PoolGuardDhcpServer extends DhcpServer
{
    parameters:
        @class(PoolGuardDhcpServer);
}
