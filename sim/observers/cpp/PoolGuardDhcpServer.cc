// LGPL-3.0-or-later: research-only correction for pinned INET 4.7.0.
// The original DhcpServer::getAvailableLease unconditionally accepts a
// previously unknown requested address, including addresses outside its pool.
// This narrow override only gates requested-IP allocation against the
// native start/capacity initialized by DhcpServer::handleStartOperation.
#include <cstdint>
#include <omnetpp.h>
#include "inet/applications/dhcp/DhcpServer.h"

using namespace inet;
using namespace omnetpp;

class PoolGuardDhcpServer final : public DhcpServer {
  protected:
    DhcpLease *getAvailableLease(Ipv4Address requestedAddress,
                                 const MacAddress& clientMAC) override {
        if (!requestedAddress.isUnspecified()) {
            const uint64_t start = ipAddressStart.getInt();
            const uint64_t requested = requestedAddress.getInt();
            const uint64_t endExclusive = start + maxNumOfClients;
            // Deliberately refuse rather than silently fall back to another
            // lease: the negative test must prove NO OFFER/ACK for .220.
            if (maxNumOfClients == 0 || requested < start
                    || requested >= endExclusive || endExclusive > 0x100000000ULL) {
                EV_WARN << "POOL_GUARD_REJECTED_REQUESTED_IPV4 requested="
                        << requestedAddress << " start=" << ipAddressStart
                        << " count=" << maxNumOfClients << endl;
                return nullptr;
            }
        }
        // Retain original behavior for in-range requests and unspecified IP.
        // This is NOT a general fix for duplicate leases, renewal or relay.
        return DhcpServer::getAvailableLease(requestedAddress, clientMAC);
    }
};

Define_Module(PoolGuardDhcpServer);
