package sim.observers;

import inet.applications.dhcp.DhcpClient;

// Native lease-expiry research owner, not a production client.
simple LeaseHoldOwnerDhcpClient extends DhcpClient
{
    parameters:
        @class(LeaseHoldOwnerDhcpClient);
}
