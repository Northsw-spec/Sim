package sim.observers;

import inet.applications.dhcp.DhcpClient;

// Research-only second BOOTP identity after an original DHCP ACK.
simple LeaseCollisionDhcpClient extends DhcpClient
{
    parameters:
        @class(LeaseCollisionDhcpClient);
}
