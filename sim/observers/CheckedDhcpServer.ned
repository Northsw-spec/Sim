package sim.observers;

import inet.applications.dhcp.DhcpServer;

// Executable bounded native INET server implementation, not RFC2131-certified.
simple CheckedDhcpServer extends DhcpServer
{
    parameters:
        @class(CheckedDhcpServer);
}
