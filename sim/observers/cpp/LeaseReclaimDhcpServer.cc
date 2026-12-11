// LGPL-3.0-or-later: limited server-side expiry experiment, not a product fix.
// INET 4.7.0 stores DhcpLease::leaseTime as the last DHCPOFFER/ACK time but
// getAvailableLease ignores it, leaving leased=true forever without renewal.
// Reclaim ONLY the one fixed expired address in a one-slot research pool.
#include <omnetpp.h>
#include "inet/applications/dhcp/DhcpServer.h"

using namespace inet;
using namespace omnetpp;

class LeaseReclaimDhcpServer final : public DhcpServer {
  protected:
    DhcpLease *getAvailableLease(
        Ipv4Address requestedAddress, const MacAddress& clientMAC) override {
        if (ipAddressStart != Ipv4Address("192.0.2.100")
                || maxNumOfClients != 1 || leaseTime != 30)
            throw cRuntimeError("research-only lease reclaim requires fixed /24 pool .100 x1, 30s");
        if (!requestedAddress.isUnspecified())
            throw cRuntimeError("research-only lease reclaim disallows Option 50");
        auto it = leased.find(Ipv4Address("192.0.2.100"));
        if (it != leased.end() && it->second.leased
                && it->second.mac != clientMAC) {
            // Last ACK timestamp, not a lifetime or expiry timestamp.
            const simtime_t expiresAt = it->second.leaseTime
                                         + SimTime(leaseTime, SIMTIME_S);
            if (simTime() >= expiresAt) {
                EV_INFO << "RESEARCH_EXPIRED_SERVER_LEASE_RECLAIM "
                        << it->first << " oldOwner=" << it->second.mac
                        << " expiredAt=" << expiresAt
                        << " claimant=" << clientMAC << endl;
                it->second.leased = false;
            }
        }
        // Inherited code now sees a free pool entry, allocates to claimant,
        // and emits the native OFFER/ACK. No manual lease injection.
        return DhcpServer::getAvailableLease(requestedAddress, clientMAC);
    }
};

Define_Module(LeaseReclaimDhcpServer);
