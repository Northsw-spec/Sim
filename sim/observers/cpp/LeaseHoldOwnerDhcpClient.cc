// LGPL-3.0-or-later: research-only DHCP client that does NOT renew.
// Let the pinned native lease timer expire, remove IPv4 from the REAL
// interface, and suppress rediscovery. This models an absent owner for
// a controlled server-expiry test; not regular DHCP client behavior.
#include <omnetpp.h>
#include "inet/applications/dhcp/DhcpClient.h"
#include "inet/networklayer/ipv4/Ipv4InterfaceData.h"

using namespace inet;
using namespace omnetpp;

class LeaseHoldOwnerDhcpClient final : public DhcpClient {
  protected:
    void scheduleTimerT1() override {
        // Deliberately suppress T1 in *this* research-only owner.
    }

    void scheduleTimerT2() override {
        // Deliberately suppress T2 in *this* research-only owner.
    }

    void handleTimer(cMessage *msg) override {
        if (msg == leaseTimer && msg->getKind() == LEASE_TIMEOUT) {
            if (clientState != BOUND || lease == nullptr)
                throw cRuntimeError("controlled DHCP owner was not BOUND at expiry");
            const auto prior = ie->getProtocolData<Ipv4InterfaceData>()->getIPAddress();
            if (prior != Ipv4Address("192.0.2.100"))
                throw cRuntimeError("controlled DHCP owner did not hold expected IPv4");
            unbindLease();
            clientState = IDLE;
            EV_INFO << "RESEARCH_OWNER_NATIVE_LEASE_EXPIRED_AND_UNBOUND "
                    << prior << " at=" << simTime() << endl;
            // Keep the original timer object allocated; inherited destructor
            // owns it. No reboot, DHCPRELEASE, or next DISCOVER is generated.
            return;
        }
        DhcpClient::handleTimer(msg);
    }
};

Define_Module(LeaseHoldOwnerDhcpClient);
