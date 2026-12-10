package sim.observers;

import inet.applications.dhcp.DhcpClient;

// Real second independent StandardHost; research-only Option 50 probe.
simple InPoolClaimDhcpClient extends DhcpClient
{
    parameters:
        @class(InPoolClaimDhcpClient);
}
