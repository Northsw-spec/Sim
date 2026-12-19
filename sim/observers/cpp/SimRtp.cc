// SPDX-License-Identifier: LGPL-3.0-or-later
// One RTP v2 PCMU stream, 8 kHz, 20 ms frames.
#include <algorithm>
#include <cmath>
#include <set>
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

class SimRtp final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    UdpSocket socket;
    cMessage *timer = nullptr;
    L3Address destination;
    bool receiver = false;
    int sent = 0, rejected = 0, duplicates = 0, reordered = 0;
    uint32_t ssrc = 0, timestamp = 0, previousStamp = 0;
    uint16_t sequence = 0, anchor = 0;
    int lowest = 0, highest = 0;
    std::set<int> seen;
    simtime_t previousArrival;
    double jitter = 0;
    cOutVector variation{"rtpJitterMs"};

    static void put32(Bytes& data, int offset, uint32_t value) {
        for (int i = 3; i >= 0; --i) {
            data[offset + i] = uint8_t(value);
            value >>= 8;
        }
    }
    static uint32_t get32(const Bytes& data, int offset) {
        uint32_t result = 0;
        for (int i = 0; i < 4; ++i) result = (result << 8) | data[offset + i];
        return result;
    }
    uint32_t randomWord() {
        return (uint32_t(intuniform(0, 65535)) << 16) | uint32_t(intuniform(0, 65535));
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("rtp-frame");
            receiver = par("receiver").boolValue();
            if (!receiver) {
                sequence = uint16_t(intuniform(0, 65535));
                timestamp = randomWord();
                ssrc = randomWord();
                destination = L3Address(Ipv4Address(par("receiverAddress").stringValue()));
            }
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(L3Address(Ipv4Address(par("localAddress").stringValue())), par("localPort").intValue());
        if (!receiver && sent < par("packetCount").intValue())
            scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) { socket.processMessage(msg); return; }
        Bytes data(172, 0xff); // 160 samples of mu-law silence
        data[0] = 0x80;
        data[1] = sent == 0 ? 0x80 : 0;
        data[2] = uint8_t(sequence >> 8);
        data[3] = uint8_t(sequence++);
        put32(data, 4, timestamp);
        put32(data, 8, ssrc);
        timestamp += 160;
        auto packet = new Packet("RTP PCMU");
        packet->insertAtBack(makeShared<BytesChunk>(data));
        socket.sendTo(packet, destination, par("receiverPort").intValue());
        if (++sent < par("packetCount").intValue()) scheduleAfter(SimTime(20, SIMTIME_MS), timer);
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        if (!receiver || packet->getDataLength() != B(172)) {
            ++rejected;
            delete packet;
            return;
        }
        const Bytes data = packet->peekDataAsBytes()->getBytes();
        delete packet;
        if (data[0] != 0x80 || (data[1] & 127) || (!seen.empty() && get32(data, 8) != ssrc)) {
            ++rejected;
            return;
        }
        const uint16_t seq = (data[2] << 8) | data[3];
        const uint32_t stamp = get32(data, 4);
        if (seen.empty()) {
            anchor = seq;
            ssrc = get32(data, 8);
        }
        // Sessions are capped below half the sequence space, even across wrap.
        int index = uint16_t(seq - anchor);
        if (index >= 32768) index -= 65536;
        if (!seen.insert(index).second) { ++duplicates; return; }
        if (index < highest) ++reordered;
        lowest = std::min(lowest, index);
        highest = std::max(highest, index);
        if (seen.size() > 1) {
            int64_t delta = uint32_t(stamp - previousStamp);
            if (delta >= 2147483648LL) delta -= 4294967296LL;
            const double deviation = (simTime() - previousArrival).dbl() * 8000 - delta;
            jitter += (std::abs(deviation) - jitter) / 16;
            variation.record(jitter / 8);
        }
        previousArrival = simTime();
        previousStamp = stamp;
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
        if (receiver) {
            recordScalar("rtpUniqueReceived", double(seen.size()));
            recordScalar("rtpDuplicates", duplicates);
            recordScalar("rtpReordered", reordered);
            recordScalar("rtpRejected", rejected);
            if (!seen.empty()) recordScalar("rtpSequenceGaps", highest - lowest + 1 - int(seen.size()));
            if (seen.size() > 1) recordScalar("rtpJitterMsFinal", jitter / 8);
        }
        else recordScalar("rtpSent", sent);
        ApplicationBase::finish();
    }
  public:
    ~SimRtp() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimRtp);
