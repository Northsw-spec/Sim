// LGPL-3.0-or-later: isolated ownership-check negative on pinned INET DHCP.
// A legitimate DHCPACK for .100 is observed first. A different BOOTP
// identity then emits INIT-REBOOT-style DHCPREQUEST for .100 directly.
// This does not claim a second physical host or actual spoof resistance.
#include <cstdint>
#include <omnetpp.h>
#include "inet/applications/dhcp/DhcpClient.h"

using namespace inet;
using namespace omnetpp;

class CrossMacRebootDhcpClient final : public DhcpClient {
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
        DhcpClient::socketDataArrived(udp, packet);
        if (!firstAck || clientState != BOUND)
            return;
        injected = true;
        const MacAddress alternate("02:11:22:33:44:55");
        if (alternate == macAddress)
            throw cRuntimeError("ownership experiment BOOTP identity was not distinct");

        const auto request = makeShared<DhcpMessage>();
        request->setOp(BOOTREQUEST);
        request->setHtype(1);
        request->setHlen(6);
        request->setHops(0);
        request->setXid(0x61C0111E);
        request->setSecs(0);
        request->setBroadcast(false);
        request->setChaddr(alternate);
        request->setSname("");
        request->setFile("");
        auto& options = request->getOptionsForUpdate();
        options.setMessageType(DHCPREQUEST);
        options.setClientIdentifier(alternate);
        options.setRequestedIp(Ipv4Address("192.0.2.100"));
        options.setParameterRequestListArraySize(4);
        options.setParameterRequestList(0, SUBNET_MASK);
        options.setParameterRequestList(1, ROUTER);
        options.setParameterRequestList(2, DNS);
        options.setParameterRequestList(3, NTP_SRV);
        // No server identifier and zero ciaddr: INIT-REBOOT path in pinned
        // DhcpServer::processDhcpMessage(). Deliberately no prior OFFER.
        request->setChunkLength(B(265)); // 236+3+9+6+6+5
        auto *fake = new Packet("DHCPREQUEST");
        fake->insertAtBack(request);
        EV_INFO << "OWNERSHIP_RESEARCH_OTHER_MAC_REBOOT_REQUEST=" << alternate
                << " REQUESTED=192.0.2.100 AFTER_FIRST_ACK" << endl;
        sendToUdp(fake, clientPort, Ipv4Address::ALLONES_ADDRESS, serverPort);
    }
};

Define_Module(CrossMacRebootDhcpClient);
