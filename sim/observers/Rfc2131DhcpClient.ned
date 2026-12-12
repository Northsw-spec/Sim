package sim.observers;

import inet.applications.dhcp.DhcpClient;

// Bounded native DHCP client for executable v3 @3 Ethernet labs.
simple Rfc2131DhcpClient extends DhcpClient
{
    parameters:
        @class(Rfc2131DhcpClient);
}
