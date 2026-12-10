// LGPL-3.0-or-later: isolated native lease-collision experiment.
// One real client first receives a valid ACK for .100. Only afterwards,
// an adversarial second DHCP identity (different BOOTP chaddr/client-id)
// sends a DISCOVER requesting the occupied .100 address. This is NOT a
// second physical host and does not prove a second address was installed.
#include <cstdint>
#include <omnetpp.h>
#include "inet/applications/dhcp/DhcpClient.h"

using namespace inet;
using namespace omnetpp;

class LeaseCollisionDhcpClient final : public DhcpClient {
  protected:
    bool injected = false;

    void socketDataArrived(UdpSocket *udp, Packet *packet) override {
        const auto& msg = packet->peekAtFront<DhcpMessage>();
        const bool firstAck = !injected && clientState == REQUESTING
            && msg->getOp() == BOOTREPLY
            && msg->getOptions().getMessageType() == DHCPACK
            && msg->getChaddr() == macAddress
            && msg->getYiaddr() == Ipv4Address("192.0.2.100")
            && msg->getXid() == xid;
        // INET owns/deletes packet here and actually configures the interface.
        DhcpClient::socketDataArrived(udp, packet);
        if (!firstAck || clientState != BOUND)
            return;
        injected = true;
        const MacAddress alternate("02:11:22:33:44:55");
        if (alternate == macAddress)
            throw cRuntimeError("collision experiment identity was not distinct");
        const auto discover = makeShared<DhcpMessage>();
        discover->setOp(BOOTREQUEST);
        discover->setHtype(1);
        discover->setHlen(6);
        discover->setHops(0);
        discover->setXid(0x61C0111D);
        discover->setSecs(0);
        discover->setBroadcast(false);
        discover->setChaddr(alternate);
        discover->setSname("");
        discover->setFile("");
        auto& options = discover->getOptionsForUpdate();
        options.setMessageType(DHCPDISCOVER);
        options.setClientIdentifier(alternate);
        options.setRequestedIp(Ipv4Address("192.0.2.100"));
        options.setParameterRequestListArraySize(4);
        options.setParameterRequestList(0, SUBNET_MASK);
        options.setParameterRequestList(1, ROUTER);
        options.setParameterRequestList(2, DNS);
        options.setParameterRequestList(3, NTP_SRV);
        // BOOTP 236 + type(3) + client-id(9) + requested-ip(6)
        // + parameter request list(6) + cookie/end(5).
        discover->setChunkLength(B(265));
        auto *fake = new Packet("DHCPDISCOVER");
        fake->insertAtBack(discover);
        EV_INFO << "COLLISION_RESEARCH_SECOND_CLIENT_CHADDR=" << alternate
                << " REQUESTED=192.0.2.100 AFTER_FIRST_ACK" << endl;
        sendToUdp(fake, clientPort, Ipv4Address::ALLONES_ADDRESS, serverPort);
    }
};

Define_Module(LeaseCollisionDhcpClient);
