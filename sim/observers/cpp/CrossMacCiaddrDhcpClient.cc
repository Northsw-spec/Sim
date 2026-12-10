// LGPL-3.0-or-later: isolated ciaddr lease-ownership negative for pinned INET.
// After an ordinary DHCPACK, spoof a different BOOTP identity's DHCPREQUEST
// with ciaddr set to the *already bound* address. No Option 50 and no server
// identifier: this intentionally enters pinned server renew/rebind handling.
// Broadcasting the research packet is REBIND-like, not proof of actual T2,
// a second host, valid lease renewal timers, or anti-spoof authentication.
#include <cstdint>
#include <omnetpp.h>
#include "inet/applications/dhcp/DhcpClient.h"

using namespace inet;
using namespace omnetpp;

class CrossMacCiaddrDhcpClient final : public DhcpClient {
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
            throw cRuntimeError("ciaddr experiment BOOTP identity was not distinct");

        const auto request = makeShared<DhcpMessage>();
        request->setOp(BOOTREQUEST);
        request->setHtype(1);
        request->setHlen(6);
        request->setHops(0);
        request->setXid(0x61C0111F);
        request->setSecs(0);
        request->setBroadcast(false);
        request->setCiaddr(Ipv4Address("192.0.2.100"));
        request->setChaddr(alternate);
        request->setSname("");
        request->setFile("");
        auto& options = request->getOptionsForUpdate();
        options.setMessageType(DHCPREQUEST);
        options.setClientIdentifier(alternate);
        options.setParameterRequestListArraySize(4);
        options.setParameterRequestList(0, SUBNET_MASK);
        options.setParameterRequestList(1, ROUTER);
        options.setParameterRequestList(2, DNS);
        options.setParameterRequestList(3, NTP_SRV);
        // No requested IP (Option 50), no server identifier (Option 54).
        // 236 BOOTP + 3 message type + 9 client ID + 6 param list + 5 magic/end.
        request->setChunkLength(B(259));
        auto *fake = new Packet("DHCPREQUEST");
        fake->insertAtBack(request);
        EV_INFO << "OWNERSHIP_RESEARCH_OTHER_MAC_CIADDR_REQUEST=" << alternate
                << " CIADDR=192.0.2.100 AFTER_FIRST_ACK" << endl;
        sendToUdp(fake, clientPort, Ipv4Address::ALLONES_ADDRESS, serverPort);
    }
};

Define_Module(CrossMacCiaddrDhcpClient);
