// LGPL-3.0-or-later: real second StandardHost requests the first host's
// already-leased .100 via Option 50 in DHCPDISCOVER. Research only.
// The normal inherited DhcpClient state machine then attempts DORA.
#include <cstdint>
#include <cstdlib>
#include <omnetpp.h>
#include "inet/applications/dhcp/DhcpClient.h"

using namespace inet;
using namespace omnetpp;

class InPoolClaimDhcpClient final : public DhcpClient {
  protected:
    void sendDiscover() override {
        xid = intuniform(0, RAND_MAX);
        const auto discover = makeShared<DhcpMessage>();
        discover->setOp(BOOTREQUEST);
        discover->setHtype(1);
        discover->setHlen(6);
        discover->setHops(0);
        discover->setXid(xid);
        discover->setSecs(0);
        discover->setBroadcast(false);
        discover->setChaddr(macAddress);
        discover->setSname("");
        discover->setFile("");
        auto& options = discover->getOptionsForUpdate();
        options.setMessageType(DHCPDISCOVER);
        options.setClientIdentifier(macAddress);
        options.setRequestedIp(Ipv4Address("192.0.2.100"));
        options.setParameterRequestListArraySize(4);
        options.setParameterRequestList(0, SUBNET_MASK);
        options.setParameterRequestList(1, ROUTER);
        options.setParameterRequestList(2, DNS);
        options.setParameterRequestList(3, NTP_SRV);
        // 236 + 3 message type + 9 client ID + 6 requested IP
        // + 6 parameter list + 5 magic cookie and END.
        discover->setChunkLength(B(265));
        auto *packet = new Packet("DHCPDISCOVER");
        packet->insertAtBack(discover);
        EV_INFO << "SECOND_REAL_HOST_REQUESTS_OCCUPIED_IP "
                << "requested=192.0.2.100 mac=" << macAddress << endl;
        sendToUdp(packet, clientPort, Ipv4Address::ALLONES_ADDRESS, serverPort);
    }
};

Define_Module(InPoolClaimDhcpClient);
