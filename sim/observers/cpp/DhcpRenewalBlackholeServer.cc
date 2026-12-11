// LGPL-3.0-or-later: controlled native-DHCP T1/T2 loss experiment.
// Drop only ciaddr-based renew/rebind DHCPREQUEST from one still-bound owner.
// Initial DORA uses inherited, untouched INET DHCP server. No product fix.
#include <omnetpp.h>
#include "inet/applications/dhcp/DhcpServer.h"

using namespace inet;
using namespace omnetpp;

class DhcpRenewalBlackholeServer final : public DhcpServer {
  protected:
    void processDhcpMessage(Packet *packet) override {
        const auto& msg = packet->peekAtFront<DhcpMessage>();
        if (msg->getOp() == BOOTREQUEST
                && msg->getOptions().getMessageType() == DHCPREQUEST
                && !msg->getCiaddr().isUnspecified()) {
            if (simTime() < SimTime(14, SIMTIME_S)
                    || msg->getCiaddr() != Ipv4Address("192.0.2.100")
                    || maxNumOfClients != 1 || leaseTime != 30)
                throw cRuntimeError(
                    "research T1/T2 blackhole encountered nonfixed native lease");
            EV_INFO << "RESEARCH_NATIVE_RENEW_REBIND_REQUEST_DROPPED ciaddr="
                    << msg->getCiaddr() << " at=" << simTime() << endl;
            delete packet;
            numReceived++;
            return;
        }
        DhcpServer::processDhcpMessage(packet);
    }
};

Define_Module(DhcpRenewalBlackholeServer);
