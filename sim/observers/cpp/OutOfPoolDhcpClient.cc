// LGPL-3.0-or-later: research-only DHCP client injecting option 50.
// Same base INET 4.7.0 DhcpClient and transport, but explicitly requests
// 192.0.2.220 in DISCOVER while the server pool is 192.0.2.100-.199.
// Never exposed to user v3 source facts or production bindings.
#include <cstdint>
#include <cstdlib>
#include <omnetpp.h>
#include "inet/applications/dhcp/DhcpClient.h"

using namespace inet;
using namespace omnetpp;

class OutOfPoolDhcpClient final : public DhcpClient {
  protected:
    void sendDiscover() override {
        xid = intuniform(0, RAND_MAX);
        const auto discover = makeShared<DhcpMessage>();
        uint16_t length = 236;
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
        length += 3;
        options.setClientIdentifier(macAddress);
        length += 9;
        options.setRequestedIp(Ipv4Address("192.0.2.220"));
        length += 6;
        options.setParameterRequestListArraySize(4);
        options.setParameterRequestList(0, SUBNET_MASK);
        options.setParameterRequestList(1, ROUTER);
        options.setParameterRequestList(2, DNS);
        options.setParameterRequestList(3, NTP_SRV);
        length += 6;
        length += 5; // Magic cookie + option END.
        discover->setChunkLength(B(length));
        auto *packet = new Packet("DHCPDISCOVER");
        packet->insertAtBack(discover);
        EV_INFO << "OUTSIDE_POOL_DISCOVER_REQUESTED_IPV4=192.0.2.220" << endl;
        sendToUdp(packet, clientPort, Ipv4Address::ALLONES_ADDRESS, serverPort);
    }
};

Define_Module(OutOfPoolDhcpClient);
