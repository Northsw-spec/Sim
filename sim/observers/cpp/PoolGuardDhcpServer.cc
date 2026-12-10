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
    // The pinned upstream INIT-REBOOT and renewal branches find a lease by
    // requested/ciaddr and ACK it without verifying its BOOTP chaddr owner.
    // Reject a request for an already allocated address if its declared
    // client MAC differs. This is a narrow RESEARCH filter, not
    // authentication (an attacker could spoof the owner's MAC).
    void processDhcpMessage(Packet *packet) override {
        const auto& msg = packet->peekAtFront<DhcpMessage>();
        if (msg->getOp() == BOOTREQUEST
                && msg->getOptions().getMessageType() == DHCPREQUEST) {
            Ipv4Address wanted = msg->getCiaddr().isUnspecified()
                    ? msg->getOptions().getRequestedIp()
                    : msg->getCiaddr();
            if (!wanted.isUnspecified()) {
                auto existing = leased.find(wanted);
                if (existing != leased.end() && existing->second.leased
                        && existing->second.mac != msg->getChaddr()) {
                    EV_WARN << "POOL_GUARD_REJECTED_OTHER_MAC_LEASE_REQUEST wanted="
                            << wanted << " owner=" << existing->second.mac
                            << " claimant=" << msg->getChaddr() << endl;
                    delete packet;
                    numReceived++;
                    return;
                }
            }
        }
        DhcpServer::processDhcpMessage(packet);
    }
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
            // The upstream method overwrites leased[requestedAddress] even if
            // that slot is actively owned by another DHCP client. Reject any
            // currently allocated address before delegating, rather than
            // erasing the original owner's lease and creating a duplicate.
            const auto occupied = leased.find(requestedAddress);
            if (occupied != leased.end() && occupied->second.leased) {
                EV_WARN << "POOL_GUARD_REJECTED_OCCUPIED_IPV4 requested="
                        << requestedAddress << " currentMac="
                        << occupied->second.mac << " claimantMac="
                        << clientMAC << endl;
                return nullptr;
            }
        }
        // Keep upstream behavior for free in-range or unspecified requests.
        // Narrow cross-MAC INIT-REBOOT and ciaddr request negatives are
        // native-observed; actual T1/T2 renewals, lease expiry, relay,
        // two physical clients and MAC authentication remain UNPROVEN.
        // This is NOT a general DHCP or RFC 2131 correctness patch.
        return DhcpServer::getAvailableLease(requestedAddress, clientMAC);
    }
};

Define_Module(PoolGuardDhcpServer);
