// SPDX-License-Identifier: LGPL-3.0-or-later
// Bounded RFC 8415 Information-request/Reply, RFC 3646 DNS option.
// No address leases, relay, retransmission, or OS resolver are modeled.
#include <arpa/inet.h>
#include <array>
#include <algorithm>
#include <map>
#include <string>
#include <cstdint>
#include <vector>
#include "inet/applications/base/ApplicationBase.h"
#include "inet/common/ModuleAccess.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/networklayer/common/L3AddressTag_m.h"
#include "inet/networklayer/common/NetworkInterface.h"
#include "inet/networklayer/contract/IInterfaceTable.h"
#include "inet/networklayer/ipv6/Ipv6InterfaceData.h"
#include "inet/transportlayer/common/L4PortTag_m.h"
#include "inet/transportlayer/contract/udp/UdpSocket.h"

using namespace inet;
using namespace omnetpp;

class SimDhcpv6Information final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    UdpSocket socket;
    cMessage *timer = nullptr;
    NetworkInterface *ie = nullptr;
    Bytes duid;
    std::array<uint8_t, 16> dns{};
    uint32_t xid = 0;
    int requests = 0, replies = 0, accepted = 0;
    std::array<uint32_t, 4> receivedDns{};

    static unsigned word(const Bytes& b, size_t p) {
        return (unsigned(b.at(p)) << 8) | b.at(p + 1);
    }
    static void option(Bytes& b, unsigned code, const Bytes& value) {
        b.push_back(code >> 8); b.push_back(code);
        b.push_back(value.size() >> 8); b.push_back(value.size());
        b.insert(b.end(), value.begin(), value.end());
    }
    static bool options(const Bytes& b, std::map<unsigned, Bytes>& out) {
        if (b.size() < 4) return false;
        for (size_t p = 4; p < b.size();) {
            if (b.size() - p < 4) return false;
            unsigned code = word(b, p), len = word(b, p + 2);
            p += 4;
            if (len > b.size() - p || out.count(code)) return false;
            out[code] = Bytes(b.begin() + p, b.begin() + p + len);
            p += len;
        }
        return true;
    }
    static uint32_t transaction(const Bytes& b) {
        return (uint32_t(b.at(1)) << 16) | (uint32_t(b.at(2)) << 8) | b.at(3);
    }
    static Bytes header(uint8_t type, uint32_t id) {
        return {type, uint8_t(id >> 16), uint8_t(id >> 8), uint8_t(id)};
    }
    void sendBytes(const Bytes& bytes, const L3Address& destination, int port) {
        auto packet = new Packet("DHCPv6");
        packet->insertAtBack(makeShared<BytesChunk>(bytes));
        socket.sendTo(packet, destination, port);
    }
    void sendRequest() {
        const auto *ipv6 = ie->getProtocolData<Ipv6InterfaceData>();
        const auto& local = ipv6->getLinkLocalAddress();
        if (local.isUnspecified() || ipv6->isTentativeAddress(local)) {
            scheduleAfter(1, timer);
            return;
        }
        xid = (uint32_t(getId()) + requests) & 0xffffff;
        Bytes msg = header(11, xid);
        option(msg, 1, duid);
        option(msg, 6, par("requestDns").boolValue() ? Bytes{0, 23} : Bytes{0, 24});
        sendBytes(msg, L3Address(Ipv6Address("ff02::1:2")), 547);
        ++requests;
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("dhcpv6-information-start");
            if (par("server").boolValue() &&
                inet_pton(AF_INET6, par("dnsAddress").stringValue(), dns.data()) != 1)
                throw cRuntimeError("Invalid DHCPv6 DNS address");
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        auto table = getModuleFromPar<IInterfaceTable>(par("interfaceTableModule"), this);
        ie = table->findInterfaceByName("eth0");
        if (!ie) throw cRuntimeError("DHCPv6 requires eth0");
        // DUID-LL, Ethernet hardware type 1, immutable interface MAC.
        uint64_t mac = ie->getMacAddress().getInt();
        duid = {0, 3, 0, 1};
        for (int shift = 40; shift >= 0; shift -= 8) duid.push_back(uint8_t(mac >> shift));
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(par("server").boolValue() ? 547 : 546);
        socket.setTimeToLive(1);
        if (par("server").boolValue())
            socket.joinMulticastGroup(L3Address(Ipv6Address("ff02::1:2")), ie->getInterfaceId());
        else {
            socket.setMulticastOutputInterface(ie->getInterfaceId());
            if (!accepted)
                scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
        }
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg == timer) sendRequest();
        else socket.processMessage(msg);
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        auto src = packet->getTag<L3AddressInd>()->getSrcAddress();
        int port = packet->getTag<L4PortInd>()->getSrcPort();
        Bytes bytes = packet->peekDataAsBytes()->getBytes();
        delete packet;
        if (src.getType() != L3Address::IPv6 || !src.isLinkLocal()) return;
        std::map<unsigned, Bytes> opts;
        if (!options(bytes, opts)) return;
        if (par("server").boolValue()) {
            if (port != 546 || bytes[0] != 11 || !opts.count(1) ||
                opts[1].empty() || !opts.count(6) || opts[6].size() % 2) return;
            Bytes reply = header(7, transaction(bytes));
            option(reply, 1, opts[1]);
            option(reply, 2, duid);
            bool wantsDns = false;
            for (size_t i = 0; i < opts[6].size(); i += 2)
                if (word(opts[6], i) == 23) wantsDns = true;
            if (wantsDns) option(reply, 23, Bytes(dns.begin(), dns.end()));
            sendBytes(reply, src, 546);
            ++replies;
        }
        else {
            if (port != 547 || bytes[0] != 7 || transaction(bytes) != xid || !requests ||
                !opts.count(1) || opts[1] != duid || !opts.count(2) || opts[2].empty() || accepted)
                return;
            bool wantsDns = par("requestDns").boolValue();
            if (wantsDns && (!opts.count(23) || opts[23].size() != 16)) return;
            if (!wantsDns && opts.count(23)) return;
            if (wantsDns) {
                for (int i = 0; i < 4; ++i) {
                    const auto& b = opts[23];
                    receivedDns[i] = (uint32_t(b[4*i]) << 24) | (uint32_t(b[4*i+1]) << 16)
                                   | (uint32_t(b[4*i+2]) << 8) | b[4*i+3];
                }
            }
            ++accepted;
        }
    }
    void socketErrorArrived(UdpSocket *, Indication *indication) override { delete indication; }
    void socketClosed(UdpSocket *) override {}
    void handleStopOperation(LifecycleOperation *) override {
        cancelEvent(timer);
        socket.close();
        delayActiveOperationFinish(par("stopOperationTimeout"));
    }
    void handleCrashOperation(LifecycleOperation *operation) override {
        cancelEvent(timer);
        if (operation->getRootModule() != getContainingNode(this)) socket.destroy();
        socket.setCallback(nullptr);
    }
    void finish() override {
        recordScalar("dhcpv6InformationRequests", requests);
        recordScalar("dhcpv6InformationReplies", replies);
        recordScalar("dhcpv6InformationAccepted", accepted);
        for (int i = 0; i < 4; ++i)
            recordScalar(("dhcpv6DnsWord" + std::to_string(i)).c_str(), double(receivedDns[i]));
        ApplicationBase::finish();
    }
  public:
    ~SimDhcpv6Information() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimDhcpv6Information);
