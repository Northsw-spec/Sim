// SPDX-License-Identifier: LGPL-3.0-or-later
// Single-hop asynchronous BFD v1, one active session per host.
#include <algorithm>
#include <cstdint>
#include <vector>
#include "inet/applications/base/ApplicationBase.h"
#include "inet/common/ModuleAccess.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/networklayer/common/HopLimitTag_m.h"
#include "inet/networklayer/common/L3AddressTag_m.h"
#include "inet/transportlayer/common/L4PortTag_m.h"
#include "inet/transportlayer/contract/udp/UdpSocket.h"

using namespace inet;
using namespace omnetpp;

class SimBfd final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    enum Phase { Down = 1, Init = 2, Up = 3 };
    Phase phase = Down;
    UdpSocket tx, rx;
    L3Address peer;
    cMessage *tick = nullptr, *expiry = nullptr;
    uint32_t localId = 0, remoteId = 0, interval = 0, remoteMin = 0;
    int multiplier = 0, diagnostic = 0, sent = 0, accepted = 0, expired = 0, rises = 0;
    simtime_t pauseAt, resumeAt;
    cOutVector states{"bfdState"};

    static uint32_t read32(const Bytes& data, int offset) {
        uint32_t result = 0;
        for (int i = 0; i < 4; ++i) result = (result << 8) | data[offset + i];
        return result;
    }
    static void append32(Bytes& data, uint32_t value) {
        for (int shift = 24; shift >= 0; shift -= 8)
            data.push_back(uint8_t(value >> shift));
    }
    uint32_t desired() const { return phase == Up ? interval : 1000000u; }
    void transition(Phase next, int reason) {
        if (phase == next) return;
        phase = next;
        diagnostic = reason;
        if (phase == Up) ++rises;
        states.record(phase);
        EV_INFO << "BFD peer " << peer << " state " << int(phase) << " diagnostic " << reason << "\n";
    }
    void transmit() {
        if (simTime() < pauseAt || simTime() >= resumeAt) {
            Bytes data{uint8_t(0x20 | diagnostic), uint8_t(phase << 6), uint8_t(multiplier), 24};
            append32(data, localId);
            append32(data, remoteId);
            append32(data, desired());
            append32(data, interval);
            append32(data, 0); // Echo disabled
            auto packet = new Packet("BFD Control");
            packet->insertAtBack(makeShared<BytesChunk>(data));
            tx.sendTo(packet, peer, 3784);
            ++sent;
        }
        scheduleAfter(SimTime(std::max(desired(), remoteMin), SIMTIME_US) * uniform(0.75, 1.0), tick);
    }
    void openSocket(UdpSocket& socket, int port) {
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(port);
    }
    void resetSession() {
        cancelEvent(tick);
        cancelEvent(expiry);
        remoteId = remoteMin = 0;
        transition(Down, 0);
    }

  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            tick = new cMessage("bfd-transmit");
            expiry = new cMessage("bfd-detection");
            localId = par("discriminator").intValue();
            interval = par("intervalMs").intValue() * 1000;
            multiplier = par("multiplier").intValue();
            pauseAt = SimTime(par("pauseSecond").intValue(), SIMTIME_S);
            resumeAt = SimTime(par("resumeSecond").intValue(), SIMTIME_S);
            peer = L3Address(Ipv4Address(par("peerAddress").stringValue()));
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        openSocket(rx, 3784);
        openSocket(tx, 49152 + int(localId % 16384));
        tx.setTimeToLive(255);
        states.record(phase);
        scheduleAfter(uniform(0.01, 0.1), tick);
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg == tick) transmit();
        else if (msg == expiry) {
            ++expired;
            transition(Down, 1);
            remoteId = remoteMin = 0;
        }
        else if (rx.belongsToSocket(msg)) rx.processMessage(msg);
        else tx.processMessage(msg);
    }
    void socketDataArrived(UdpSocket *socket, Packet *packet) override {
        const auto ttl = packet->findTag<HopLimitInd>();
        if (socket != &rx || !ttl || ttl->getHopLimit() != 255 ||
            packet->getDataLength() != B(24) ||
            packet->getTag<L3AddressInd>()->getSrcAddress() != peer ||
            packet->getTag<L4PortInd>()->getSrcPort() < 49152) {
            delete packet;
            return;
        }
        const Bytes data = packet->peekDataAsBytes()->getBytes();
        delete packet;
        const int other = data[1] >> 6;
        const uint32_t sender = read32(data, 4), receiver = read32(data, 8);
        const uint32_t requested = read32(data, 12), minimum = read32(data, 16);
        if ((data[0] >> 5) != 1 || (data[1] & 0x3f) || data[2] < 2 || data[3] != 24 ||
            !sender || !other || (receiver ? receiver != localId : other != Down) ||
            !requested || requested > 1000000 || !minimum || minimum > 1000000 ||
            read32(data, 20) != 0) return;
        ++accepted;
        remoteId = sender;
        remoteMin = minimum;
        const Phase before = phase;
        if (phase == Down && other == Down) transition(Init, 0);
        else if (phase == Down && other == Init) transition(Up, 0);
        else if (phase == Init && other != Down) transition(Up, 0);
        else if (phase == Up && other == Down) transition(Down, 3);

        cancelEvent(expiry);
        if (phase != Down)
            scheduleAfter(SimTime(int64_t(data[2]) * std::max(interval, requested), SIMTIME_US), expiry);
        if (phase != before) {
            cancelEvent(tick);
            transmit();
        }
    }
    void socketErrorArrived(UdpSocket *, Indication *indication) override { delete indication; }
    void socketClosed(UdpSocket *) override {}
    void handleStopOperation(LifecycleOperation *) override {
        resetSession();
        rx.close();
        tx.close();
        delayActiveOperationFinish(par("stopOperationTimeout"));
    }
    void handleCrashOperation(LifecycleOperation *operation) override {
        resetSession();
        if (operation->getRootModule() != getContainingNode(this)) {
            rx.destroy();
            tx.destroy();
        }
    }
    void finish() override {
        recordScalar("bfdUp", phase == Up);
        recordScalar("bfdUpTransitions", rises);
        recordScalar("bfdDetectionTimeouts", expired);
        recordScalar("bfdControlSent", sent);
        recordScalar("bfdControlAccepted", accepted);
        ApplicationBase::finish();
    }
  public:
    ~SimBfd() override {
        if (tick) cancelAndDelete(tick);
        if (expiry) cancelAndDelete(expiry);
    }
};

Define_Module(SimBfd);
