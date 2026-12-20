// SPDX-License-Identifier: LGPL-3.0-or-later
// Unicast SNTP over INET UDP, with a simulated stratum-one clock.
#include <cmath>
#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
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

class SimNtp final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    UdpSocket socket;
    cMessage *timer = nullptr;
    Ipv4Address serverAddress;
    uint64_t outstanding = 0;
    int sent = 0, received = 0, served = 0, requests = 0;
    double offset = 0, delay = 0;
    cOutVector offsets{"ntpOffsetMs"}, delays{"ntpRoundTripMs"};

    static constexpr double scale = 4294967296.0;
    uint64_t now() const {
        // Keep the epoch out of floating-point arithmetic.
        const double seconds = simTime().dbl() + par("offsetMs").intValue() / 1000.0;
        const auto whole = std::floor(seconds);
        return (uint64_t(3900000000LL + int64_t(whole)) << 32)
                + uint64_t(std::llround((seconds - whole) * scale));
    }
    static double milliseconds(uint64_t a, uint64_t b) {
        const uint64_t diff = a - b;
        return (diff >> 63 ? -double(b - a) : double(diff)) * (1000.0 / scale);
    }
    static void stamp(Bytes& data, size_t pos, uint64_t value) {
        for (int i = 7; i >= 0; --i) {
            data[pos + i] = uint8_t(value);
            value >>= 8;
        }
    }
    static uint64_t readStamp(const Bytes& data, size_t pos) {
        uint64_t value = 0;
        for (int i = 0; i < 8; ++i) value = (value << 8) | data[pos + i];
        return value;
    }
    void sendPacket(const Bytes& bytes, const L3Address& destination, int port) {
        auto packet = new Packet("NTP-message");
        packet->insertAtBack(makeShared<BytesChunk>(bytes));
        socket.sendTo(packet, destination, port);
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) timer = new cMessage("ntp-poll");
    }
    void handleStartOperation(LifecycleOperation *) override {
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        const bool server = par("server").boolValue();
        socket.bind(server ? 123 : -1);
        outstanding = 0;
        if (!server && sent < par("samples").intValue()) {
            serverAddress = Ipv4Address(par("serverAddress").stringValue());
            const simtime_t start = par("startTime");
            scheduleAt(std::max(start, simTime()), timer);
        }
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) { socket.processMessage(msg); return; }
        Bytes request(48, 0);
        request[0] = 0x23;
        request[2] = 4;
        outstanding = now();
        stamp(request, 40, outstanding);
        sendPacket(request, L3Address(serverAddress), 123);
        if (++sent < par("samples").intValue()) scheduleAfter(16, timer);
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        const auto arrival = now();
        const auto source = packet->getTag<L3AddressInd>()->getSrcAddress();
        const int port = packet->getTag<L4PortInd>()->getSrcPort();
        if (packet->getDataLength() != B(48) || source.getType() != L3Address::IPv4) {
            delete packet;
            return;
        }
        Bytes data = packet->peekDataAsBytes()->getBytes();
        delete packet;
        const auto transmit = readStamp(data, 40);
        if (!transmit) return;
        if (par("server").boolValue()) {
            if ((data[0] & 0x3f) != 0x23 || port <= 0) return;
            ++requests;
            if (!par("respond").boolValue()) return;
            Bytes reply(48, 0);
            reply[0] = 0x24;
            reply[1] = 1;
            reply[2] = 4;
            reply[3] = uint8_t(-20);
            reply[12] = 'G'; reply[13] = 'P'; reply[14] = 'S';
            stamp(reply, 16, arrival);
            stamp(reply, 24, transmit);
            stamp(reply, 32, arrival);
            stamp(reply, 40, now());
            sendPacket(reply, source, port);
            ++served;
            return;
        }
        const auto receive = readStamp(data, 32);
        if (source.toIpv4() != serverAddress || port != 123 || !outstanding ||
                readStamp(data, 24) != outstanding || !receive ||
                (data[0] & 0x3f) != 0x24 || (data[0] >> 6) == 3 ||
                data[1] == 0 || data[1] > 15) return;
        offset = (milliseconds(receive, outstanding) + milliseconds(transmit, arrival)) / 2;
        delay = milliseconds(arrival, outstanding) - milliseconds(transmit, receive);
        outstanding = 0;
        ++received;
        offsets.record(offset);
        delays.record(delay);
    }
    void socketErrorArrived(UdpSocket *, Indication *indication) override { delete indication; }
    void socketClosed(UdpSocket *) override {}
    void handleStopOperation(LifecycleOperation *) override {
        cancelEvent(timer); socket.close(); delayActiveOperationFinish(par("stopOperationTimeout"));
    }
    void handleCrashOperation(LifecycleOperation *operation) override {
        cancelEvent(timer);
        if (operation->getRootModule() != getContainingNode(this)) socket.destroy();
        socket.setCallback(nullptr);
    }
    void finish() override {
        if (par("server").boolValue()) {
            recordScalar("ntpRequestsReceived", requests);
            recordScalar("ntpRepliesSent", served);
        }
        else {
            recordScalar("ntpRequestsSent", sent);
            recordScalar("ntpRepliesReceived", received);
            if (received) {
                recordScalar("ntpLastOffsetMs", offset);
                recordScalar("ntpLastRoundTripMs", delay);
            }
        }
        ApplicationBase::finish();
    }
  public:
    ~SimNtp() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimNtp);
