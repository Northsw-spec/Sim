package sim.observers;

import inet.applications.dhcp.DhcpClient;

// Isolated native cross-MAC INIT-REBOOT research only; not a product host.
simple CrossMacRebootDhcpClient extends DhcpClient
{
    parameters:
        @class(CrossMacRebootDhcpClient);
}
