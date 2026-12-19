// SPDX-License-Identifier: LGPL-3.0-or-later
// CoAP confirmable GET with a piggybacked ACK over IPv4 UDP.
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

class SimCoap final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    double initialTimeout = 0;
    UdpSocket socket;
    cMessage *timer = nullptr;
    L3Address serverAddress;
    Bytes request;
    simtime_t started;
    int attempts = 0, replies = 0, rejected = 0;
    bool server = false, resolved = false, timedOut = false;

    void sendBytes(const Bytes& data, const L3Address& dest, int port) {
        auto packet = new Packet(server ? "CoAP ACK" : "CoAP GET");
        packet->insertAtBack(makeShared<BytesChunk>(data));
        socket.sendTo(packet, dest, port);
    }
    Bytes pathOptions() const {
        const std::string path = par("path").stringValue();
        Bytes options;
        size_t start = 1;
        while (start < path.size()) {
            auto end = path.find('/', start);
            if (end == std::string::npos) end = path.size();
            const auto length = end - start;
            // Uri-Path is option 11. Subsequent segments repeat that option.
            options.push_back(uint8_t((options.empty() ? 0xb0 : 0) | (length < 13 ? length : 13)));
            if (length >= 13) options.push_back(uint8_t(length - 13));
            options.insert(options.end(), path.begin() + start, path.begin() + end);
            start = end + 1;
        }
        return options;
    }
    void respond(const Bytes& data, const L3Address& source, int port) {
        if (data[0] != 0x42 || data[1] != 1) { ++rejected; return; }
        size_t pos = 6;
        while (pos < data.size()) {
            const uint8_t header = data[pos];
            if ((header >> 4) != (pos == 6 ? 11 : 0)) { ++rejected; return; }
            ++pos;
            size_t length = header & 15;
            if (length == 13 && pos < data.size()) length += data[pos++];
            else if (length >= 13) { ++rejected; return; }
            if (!length || pos + length > data.size()) { ++rejected; return; }
            pos += length;
        }
        const bool found = Bytes(data.begin()+6, data.end()) == pathOptions();
        Bytes reply{0x62, uint8_t(found ? 69 : 132), data[2], data[3], data[4], data[5]};
        if (found) {
            const std::string text = par("resourceText").stringValue();
            reply.insert(reply.end(), {0xc0, 0xff}); // Content-Format 0 (text/plain), payload marker
            reply.insert(reply.end(), text.begin(), text.end());
        }
        sendBytes(reply, source, port);
        ++replies;
    }
    void acceptResponse(const Bytes& data, const L3Address& source, int port) {
        if (!attempts || timedOut || resolved) return;
        if (source != serverAddress || port != par("serverPort").intValue() || data[0] != 0x62 ||
            !std::equal(request.begin()+2, request.begin()+6, data.begin()+2)) {
            ++rejected;
            return;
        }
        if (data[1] == 69 && data.size() > 8 && data[6] == 0xc0 && data[7] == 0xff) {
            recordScalar("coapPayloadBytes", double(data.size()-8));
            EV_INFO << "CoAP 2.05 " << par("path").stringValue() << " "
                    << std::string(data.begin()+8, data.end()) << "\n";
            recordScalar("coapResponseCode", 205);
        }
        else if (data[1] == 132 && data.size() == 6) recordScalar("coapResponseCode", 404);
        else { ++rejected; return; }
        cancelEvent(timer);
        resolved = true;
        recordScalar("coapElapsedSeconds", (simTime() - started).dbl());
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("coap-binding");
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
        if (attempts == 5) { timedOut = true; return; }
        if (!attempts) {
            started = simTime();
            initialTimeout = uniform(2.0, 3.0);
            request = {0x42, 1}; // Confirmable GET, two-byte token
            for (int i = 0; i < 4; ++i) request.push_back(uint8_t(intuniform(0,255)));
            const auto options = pathOptions();
            request.insert(request.end(), options.begin(), options.end());
        }
        sendBytes(request, serverAddress, par("serverPort").intValue());
        scheduleAfter(initialTimeout * (1 << attempts), timer);
        ++attempts;
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        const auto source = packet->getTag<L3AddressInd>()->getSrcAddress();
        const int port = packet->getTag<L4PortInd>()->getSrcPort();
        if (port <= 0 || source.getType() != L3Address::IPv4 ||
            packet->getDataLength() < B(6) || packet->getDataLength() > B(1032)) {
            ++rejected;
            delete packet;
            return;
        }
        const Bytes data = packet->peekDataAsBytes()->getBytes();
        delete packet;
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
        recordScalar("coapRejected", rejected);
        if (server) recordScalar("coapRepliesSent", replies);
        else {
            recordScalar("coapAttempts", attempts);
            recordScalar("coapReplyReceived", resolved);
            recordScalar("coapTimedOut", timedOut);
        }
        ApplicationBase::finish();
    }
  public:
    ~SimCoap() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimCoap);
