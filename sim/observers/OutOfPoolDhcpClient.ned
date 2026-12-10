package sim.observers;

import inet.applications.dhcp.DhcpClient;

// Research-only adversarial DHCPDISCOVER option 50; no product binding.
simple OutOfPoolDhcpClient extends DhcpClient
{
    parameters:
        @class(OutOfPoolDhcpClient);
}
