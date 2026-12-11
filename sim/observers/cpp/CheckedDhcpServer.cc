// SPDX-License-Identifier: LGPL-3.0-or-later
//
// Real, executable OMNeT++/INET DHCP server subclass. Unlike the
// separate research-only single-defect guards, this combines actual
// address-pool membership, ownership, and timed expiration safety
// for finite native Ethernet DHCP labs.
//
// It does not implement client authentication, relay, RELEASE/DECLINE,
// conflict detection, persistence, full RFC 2131 or production DHCP.
#include <cstdint>
#include <omnetpp.h>
#include "inet/applications/dhcp/DhcpServer.h"

using namespace inet;
using namespace omnetpp;

class CheckedDhcpServer final : public DhcpServer {
  private:
    bool insidePool(Ipv4Address candidate) const {
        if (candidate.isUnspecified() || maxNumOfClients == 0)
            return false;
        const std::uint64_t start = ipAddressStart.getInt();
        const std::uint64_t end = start + maxNumOfClients;
        const std::uint64_t value = candidate.getInt();
        return end <= 0x100000000ULL && start <= value && value < end;
    }

    bool expired(const DhcpLease& lease) const {
        if (!lease.leased || leaseTime == 0)
            return false;
        return simTime() >= lease.leaseTime + SimTime(leaseTime, SIMTIME_S);
    }

    void retireExpiredLeases() {
        for (auto& [ip, slot] : leased) {
            if (expired(slot)) {
                EV_INFO << "CHECKED_DHCP_RETIRED_EXPIRED_IPV4 " << ip
                        << " oldClient=" << slot.mac
                        << " at=" << simTime() << endl;
                // Don't erase the map element: the parent allocator safely
                // reuses a stored free entry and fills the new MAC/transaction.
                // getLeaseByMac below never matches an unleased old MAC.
                slot.leased = false;
            }
        }
    }

    void discard(Packet *packet, const char *why) {
        EV_WARN << "CHECKED_DHCP_REJECTED_REQUEST " << why << endl;
        delete packet;
        numReceived++;
    }

  protected:
    DhcpLease *getLeaseByMac(MacAddress mac) override {
        retireExpiredLeases();
        for (auto& entry : leased) {
            if (entry.second.leased && entry.second.mac == mac
                    && insidePool(entry.second.ip))
                return &entry.second;
        }
        return nullptr;
    }

    DhcpLease *getAvailableLease(
        Ipv4Address requestedAddress, const MacAddress& clientMAC) override {
        retireExpiredLeases();
        if (!requestedAddress.isUnspecified()) {
            if (!insidePool(requestedAddress)) {
                EV_WARN << "CHECKED_DHCP_REJECTED_OUT_OF_POOL "
                        << requestedAddress << endl;
                return nullptr;
            }
            const auto occupied = leased.find(requestedAddress);
            if (occupied != leased.end() && occupied->second.leased) {
                EV_WARN << "CHECKED_DHCP_REJECTED_OCCUPIED_IPV4 "
                        << requestedAddress << " owner=" << occupied->second.mac
                        << " claimant=" << clientMAC << endl;
                return nullptr;
            }
        }
        // The parent emits native DHCPOFFER/ACK; no synthetic lease, BOOTP
        // packet, or client IPv4 state is constructed by this subclass.
        return DhcpServer::getAvailableLease(requestedAddress, clientMAC);
    }

    void processDhcpMessage(Packet *packet) override {
        const auto& msg = packet->peekAtFront<DhcpMessage>();
        if (msg->getOp() == BOOTREQUEST
                && msg->getOptions().getMessageType() == DHCPREQUEST) {
            retireExpiredLeases();
            const auto claimed = msg->getCiaddr().isUnspecified()
                    ? msg->getOptions().getRequestedIp()
                    : msg->getCiaddr();
            if (!claimed.isUnspecified()) {
                if (!insidePool(claimed)) {
                    discard(packet, "request outside configured pool");
                    return;
                }
                const auto it = leased.find(claimed);
                if (it != leased.end()) {
                    if (!it->second.leased || it->second.mac != msg->getChaddr()) {
                        discard(packet, "request has no active matching owner");
                        return;
                    }
                }
                else if (!msg->getCiaddr().isUnspecified()) {
                    // Unknown ciaddr is not an already existing lease.
                    discard(packet, "unknown renewal or rebind address");
                    return;
                }
            }
        }
        DhcpServer::processDhcpMessage(packet);
    }
};

Define_Module(CheckedDhcpServer);
