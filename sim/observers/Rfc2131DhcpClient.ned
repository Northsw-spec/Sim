package sim.observers;

import inet.applications.dhcp.DhcpClient;

// Research-only subclass. No production v3 binding or advertised feature.
simple Rfc2131DhcpClient extends DhcpClient
{
    parameters:
        @class(Rfc2131DhcpClient);
}
