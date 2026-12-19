// SPDX-License-Identifier: LGPL-3.0-or-later
// Unauthenticated STUN Binding over IPv4 UDP, XOR-MAPPED-ADDRESS only.
#include <algorithm>
#include <cstdint>
#include <vector>
#include "inet/applications/base/ApplicationBase.h"
#include "inet/common/ModuleAccess.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/networklayer/common/L3AddressTag_m.h"
#include "inet/transportlayer/common/L4PortTag_m.h"
#include "inet/transportlayer/contract/udp/UdpSocket.h"

using namespace inet;
using namespace omnetpp;

class SimStun final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    static constexpr uint32_t cookie = 0x2112a442u;
    UdpSocket socket;
    cMessage *timer = nullptr;
    L3Address serverAddress;
    Bytes request;
    simtime_t started;
    int attempts = 0, replies = 0, rejected = 0;
    bool server = false, resolved = false, timedOut = false;

    void sendBytes(const Bytes& data, const L3Address& dest, int port) {
        auto packet = new Packet(server ? "STUN Binding Success" : "STUN Binding Request");
        packet->insertAtBack(makeShared<BytesChunk>(data));
        socket.sendTo(packet, dest, port);
    }
    void respond(Bytes data, const L3Address& source, int port) {
        if (data.size() != 20 || data[0] || data[1] != 1 || data[2] || data[3]) {
            ++rejected;
            return;
        }
        data[0] = 1;
        data[3] = 12;
        const uint16_t mappedPort = port ^ (cookie >> 16);
        const uint32_t mappedIp = source.toIpv4().getInt() ^ cookie;
        data.insert(data.end(), {0,0x20,0,8,0,1,uint8_t(mappedPort >> 8),uint8_t(mappedPort)});
        for (int shift = 24; shift >= 0; shift -= 8)
            data.push_back(uint8_t(mappedIp >> shift));
        sendBytes(data, source, port);
        ++replies;
    }
    void acceptResponse(const Bytes& data, const L3Address& source, int port) {
        if (!attempts || timedOut || resolved) return;
        if (source != serverAddress || port != par("serverPort").intValue() ||
            data.size() != 32 || data[0] != 1 || data[1] != 1 || data[2] || data[3] != 12 ||
            !std::equal(request.begin() + 8, request.end(), data.begin() + 8) ||
            data[20] || data[21] != 0x20 || data[22] || data[23] != 8 || data[24] || data[25] != 1) {
            ++rejected;
            return;
        }
        const int mappedPort = ((data[26] << 8) | data[27]) ^ (cookie >> 16);
        uint32_t ip = 0;
        for (int i = 28; i < 32; ++i) ip = (ip << 8) | data[i];
        ip ^= cookie;
        if (!mappedPort || !ip) { ++rejected; return; }
        cancelEvent(timer);
        resolved = true;
        const Ipv4Address local(par("localAddress").stringValue());
        recordScalar("stunMappedIpv4", double(ip));
        recordScalar("stunMappedPort", mappedPort);
        recordScalar("stunAddressChanged", local.getInt() != ip);
        recordScalar("stunPortChanged", par("localPort").intValue() != mappedPort);
        recordScalar("stunElapsedSeconds", (simTime() - started).dbl());
        EV_INFO << "STUN " << local << ":" << par("localPort").intValue()
                << " observed as " << Ipv4Address(ip) << ":" << mappedPort << "\n";
    }

  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("stun-binding");
            server = par("server").boolValue();
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(L3Address(Ipv4Address(par("localAddress").stringValue())), par("localPort").intValue());
        if (!server && !resolved && !timedOut) {
            serverAddress = L3Address(Ipv4Address(par("serverAddress").stringValue()));
            scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
        }
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) { socket.processMessage(msg); return; }
        if (attempts == 7) { timedOut = true; return; }
        if (!attempts) {
            started = simTime();
            request = {0,1,0,0,0x21,0x12,0xa4,0x42};
            // Reproducible simulation ID, reused for retransmissions.
            for (int i = 0; i < 12; ++i) request.push_back(uint8_t(intuniform(0,255)));
        }
        sendBytes(request, serverAddress, par("serverPort").intValue());
        scheduleAfter(attempts == 6 ? 8.0 : 0.5 * (1 << attempts), timer);
        ++attempts;
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        const auto source = packet->getTag<L3AddressInd>()->getSrcAddress();
        const int port = packet->getTag<L4PortInd>()->getSrcPort();
        if (port <= 0 || source.getType() != L3Address::IPv4 ||
            packet->getDataLength() != B(server ? 20 : 32)) {
            ++rejected;
            delete packet;
            return;
        }
        const Bytes data = packet->peekDataAsBytes()->getBytes();
        delete packet;
        if (data[4] != 0x21 || data[5] != 0x12 || data[6] != 0xa4 || data[7] != 0x42) {
            ++rejected;
            return;
        }
        if (server) respond(data, source, port);
        else acceptResponse(data, source, port);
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
    }
    void finish() override {
        recordScalar("stunRejected", rejected);
        if (server) recordScalar("stunRepliesSent", replies);
        else {
            recordScalar("stunAttempts", attempts);
            recordScalar("stunResolved", resolved);
            recordScalar("stunTimedOut", timedOut);
        }
        ApplicationBase::finish();
    }
  public:
    ~SimStun() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimStun);
