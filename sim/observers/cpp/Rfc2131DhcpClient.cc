// SPDX-License-Identifier: LGPL-3.0-or-later
// Native RFC 2131 DHCPREQUEST encoding for the pinned INET 4.7.0 client.
//
// REQUESTING retains the DISCOVER/OFFER xid. INIT-REBOOT, RENEWING and
// REBINDING initiate new transactions. Their ciaddr, server identifier,
// requested-IP option and destination are distinct by RFC 2131 section 4.3.2.
// The upstream INET state/timer/IPv4 implementation remains authoritative;
// this subclass never fabricates a lease or application-level success.
#include <cstdint>
#include <cstdlib>
#include <omnetpp.h>
#include "inet/applications/dhcp/DhcpClient.h"
#include "inet/applications/dhcp/DhcpMessage_m.h"
#include "inet/networklayer/ipv4/Ipv4InterfaceData.h"

using namespace inet;
using namespace omnetpp;

class Rfc2131DhcpClient final : public DhcpClient {
  private:
    // These are actual C++ engine observations, not synthetic source facts.
    // They are recorded as OMNeT++ scalars at simulation shutdown and
    // independently re-read from the immutable native .sca result.
    unsigned int t1RequestsSent = 0;
    unsigned int t1AcksAccepted = 0;
    unsigned int t2RebindRequestsSent = 0;
    unsigned int t2RebindAcksAccepted = 0;
    // The address is read back from the actual INET network interface
    // AFTER DhcpClient::bindLease(), never from an OFFER, authoring fact
    // or an expected scenario value. 0 means no ACK was ever bound.
    uint32_t lastBoundIpv4 = 0;

  protected:
    void handleDhcpAck(const Ptr<const DhcpMessage>& ack) override {
        // DhcpClient::handleDhcpMessage has already checked BOOTREPLY,
        // xid and the client state before calling this virtual method.
        const bool wasRenewing = clientState == RENEWING;
        const bool wasRebinding = clientState == REBINDING;
        DhcpClient::handleDhcpAck(ack);
        // Verify the actual runtime host state, not merely an ACK body.
        // An ACK that did not bind the recorded IPv4 is not successful.
        if (ie == nullptr || lease == nullptr)
            throw cRuntimeError("DHCPACK handled without a live client interface");
        const auto bound = ie->getProtocolData<Ipv4InterfaceData>()->getIPAddress();
        if (bound.isUnspecified() || bound != lease->ip)
            throw cRuntimeError("DHCPACK did not bind the client's recorded IPv4");
        lastBoundIpv4 = bound.getInt();
        // Count only a genuine native renewal ACK after successful binding.
        if (wasRenewing)
            ++t1AcksAccepted;
        if (wasRebinding)
            ++t2RebindAcksAccepted;
    }

    void finish() override {
        recordScalar("dhcpT1RenewRequestsSent", t1RequestsSent);
        recordScalar("dhcpT1RenewAcksAccepted", t1AcksAccepted);
        recordScalar("dhcpT2RebindRequestsSent", t2RebindRequestsSent);
        recordScalar("dhcpT2RebindAcksAccepted", t2RebindAcksAccepted);
        // Exact UINT32 IPv4 is lossless in an IEEE double scalar (32 bits).
        // The native .sca must identify each physical client separately.
        recordScalar("dhcpLastBoundIpv4U32", static_cast<double>(lastBoundIpv4));
        DhcpClient::finish();
    }

    void sendRequest() override {
        if (lease == nullptr || lease->ip.isUnspecified())
            throw cRuntimeError("RFC2131 DHCPREQUEST requires a recorded nonempty lease");

        const bool selecting = clientState == REQUESTING;
        const bool reboot = clientState == INIT_REBOOT;
        const bool renewing = clientState == RENEWING;
        const bool rebinding = clientState == REBINDING;
        if (!selecting && !reboot && !renewing && !rebinding)
            throw cRuntimeError("RFC2131 DHCPREQUEST attempted in an unsupported state");

        // A REQUEST selecting a DHCPOFFER is part of the existing DORA
        // transaction. Only independent transactions may generate a new xid.
        if (!selecting)
            xid = intuniform(0, RAND_MAX);

        const auto request = makeShared<DhcpMessage>();
        uint16_t length = 236;
        request->setOp(BOOTREQUEST);
        request->setHtype(1);
        request->setHlen(6);
        request->setHops(0);
        request->setXid(xid);
        request->setSecs(0);
        request->setBroadcast(false);
        request->setYiaddr(Ipv4Address());
        request->setGiaddr(Ipv4Address());
        request->setChaddr(macAddress);
        request->setSname("");
        request->setFile("");

        auto& options = request->getOptionsForUpdate();
        options.setMessageType(DHCPREQUEST);
        length += 3;
        options.setClientIdentifier(macAddress);
        length += 9;
        options.setParameterRequestListArraySize(4);
        options.setParameterRequestList(0, SUBNET_MASK);
        options.setParameterRequestList(1, ROUTER);
        options.setParameterRequestList(2, DNS);
        options.setParameterRequestList(3, NTP_SRV);
        length += 6;

        // RFC 2131 Table 4: SELECTING and INIT-REBOOT use option 50 and
        // zero ciaddr, but only SELECTING sends option 54. RENEW/REBIND
        // must never transmit either option 50 or option 54.
        L3Address recipient;
        if (selecting) {
            if (lease->serverId.isUnspecified())
                throw cRuntimeError("SELECTING DHCPREQUEST missing OFFER server identifier");
            options.setServerIdentifier(lease->serverId);
            length += 6;
            options.setRequestedIp(lease->ip);
            length += 6;
            request->setCiaddr(Ipv4Address());
            recipient = Ipv4Address::ALLONES_ADDRESS;
            EV_INFO << "RFC2131 DHCPREQUEST SELECTING broadcast, retained xid="
                    << xid << " requested=" << lease->ip << endl;
        }
        else if (reboot) {
            options.setRequestedIp(lease->ip);
            length += 6;
            request->setCiaddr(Ipv4Address());
            recipient = Ipv4Address::ALLONES_ADDRESS;
            EV_INFO << "RFC2131 DHCPREQUEST INIT_REBOOT broadcast, xid="
                    << xid << " requested=" << lease->ip << endl;
        }
        else {
            // The currently assigned IPv4 belongs in ciaddr. T1 uses the
            // original server IP; T2 searches any server by broadcast.
            request->setCiaddr(lease->ip);
            if (renewing) {
                if (lease->serverId.isUnspecified())
                    throw cRuntimeError("RENEWING DHCPREQUEST missing server identifier");
                recipient = lease->serverId;
                EV_INFO << "RFC2131 DHCPREQUEST RENEWING unicast, ciaddr="
                        << lease->ip << " server=" << lease->serverId
                        << " xid=" << xid << endl;
            }
            else {
                recipient = Ipv4Address::ALLONES_ADDRESS;
                EV_INFO << "RFC2131 DHCPREQUEST REBINDING broadcast, ciaddr="
                        << lease->ip << " xid=" << xid << endl;
            }
        }

        length += 5;  // DHCP magic cookie and end-of-options marker.
        request->setChunkLength(B(length));
        auto *packet = new Packet("DHCPREQUEST");
        packet->insertAtBack(request);
        sendToUdp(packet, clientPort, recipient, serverPort);
        if (renewing)
            ++t1RequestsSent;
        if (rebinding)
            ++t2RebindRequestsSent;
    }
};

Define_Module(Rfc2131DhcpClient);
