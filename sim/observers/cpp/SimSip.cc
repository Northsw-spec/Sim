// SPDX-License-Identifier: LGPL-3.0-or-later
// Direct SIP OPTIONS transaction over IPv4 UDP.
#include <algorithm>
#include <sstream>
#include <string>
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

class SimSip final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    UdpSocket socket;
    cMessage *timer = nullptr;
    L3Address peer;
    simtime_t started;
    bool server = false, timedOut = false;
    int attempts = 0, replies = 0, rejected = 0, status = 0;
    std::string request, via, origin, target, callId;

    static std::string header(const std::string& msg, const std::string& key) {
        const auto token = "\r\n" + key + ": ";
        auto first = msg.find(token);
        if (first == std::string::npos) return {};
        first += token.size();
        auto end = msg.find("\r\n", first);
        if (end == std::string::npos || msg.find(token, end) != std::string::npos) return {};
        return msg.substr(first, end - first);
    }
    void buildRequest() {
        const std::string local = par("localAddress").stringValue();
        const auto port = std::to_string(par("localPort").intValue());
        const auto uri = std::string("sip:") + par("serverAddress").stringValue()
                         + ":" + std::to_string(par("serverPort").intValue());
        const auto id = std::to_string(getId()) + "-" + std::to_string(intuniform(1, 999999999));
        via = "SIP/2.0/UDP " + local + ":" + port + ";branch=z9hG4bK" + id + ";rport";
        origin = "<sip:probe@" + local + ":" + port + ">;tag=" + id;
        target = "<" + uri + ">";
        callId = id + "@" + local;
        request = "OPTIONS " + uri + " SIP/2.0\r\nVia: " + via +
                  "\r\nMax-Forwards: 70\r\nFrom: " + origin + "\r\nTo: " + target +
                  "\r\nCall-ID: " + callId + "\r\nCSeq: 1 OPTIONS\r\nContent-Length: 0\r\n\r\n";
    }
    void sendText(const std::string& msg, const L3Address& dest, int port) {
        auto packet = new Packet(server ? "SIP response" : "SIP OPTIONS");
        packet->insertAtBack(makeShared<BytesChunk>(Bytes(msg.begin(), msg.end())));
        socket.sendTo(packet, dest, port);
    }
    void respond(const std::string& msg, const L3Address& source, int port) {
        const auto v = header(msg, "Via"), from = header(msg, "From");
        const auto to = header(msg, "To"), id = header(msg, "Call-ID");
        const auto uri = std::string("sip:") + par("localAddress").stringValue()
                         + ":" + std::to_string(par("localPort").intValue());
        if (msg.find("OPTIONS " + uri + " SIP/2.0\r\n") != 0 || to != "<" + uri + ">" ||
            v.find("SIP/2.0/UDP ") != 0 || v.find(";branch=z9hG4bK") == std::string::npos ||
            v.size() < 6 || v.compare(v.size()-6, 6, ";rport") || from.empty() || id.empty() ||
            header(msg, "Max-Forwards") != "70") { ++rejected; return; }
        if (!par("respond").boolValue()) return;
        std::ostringstream out;
        out << (par("available").boolValue() ? "SIP/2.0 200 OK" : "SIP/2.0 503 Service Unavailable")
            << "\r\nVia: " << v << "=" << port << ";received=" << source
            << "\r\nFrom: " << from << "\r\nTo: " << to << ";tag=sim-" << getId() << "-" << id.substr(0,id.find('@'))
            << "\r\nCall-ID: " << id << "\r\nCSeq: 1 OPTIONS\r\nAllow: OPTIONS\r\nContent-Length: 0\r\n\r\n";
        sendText(out.str(), source, port);
        ++replies;
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("sip-options-retry");
            server = par("server").boolValue();
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(L3Address(Ipv4Address(par("localAddress").stringValue())), par("localPort").intValue());
        if (!server && !status && !timedOut) {
            peer = L3Address(Ipv4Address(par("serverAddress").stringValue()));
            scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
        }
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) { socket.processMessage(msg); return; }
        if (!attempts) { started = simTime(); buildRequest(); }
        const auto deadline = started + SimTime(32, SIMTIME_S);
        if (simTime() >= deadline) { timedOut = true; return; }
        sendText(request, peer, par("serverPort").intValue());
        const auto delay = SimTime(500 << std::min(attempts, 3), SIMTIME_MS);
        ++attempts;
        scheduleAt(std::min(deadline, simTime() + delay), timer);
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        const auto source = packet->getTag<L3AddressInd>()->getSrcAddress();
        const int port = packet->getTag<L4PortInd>()->getSrcPort();
        if (packet->getDataLength() < B(4) || packet->getDataLength() > B(1500) ||
            source.getType() != L3Address::IPv4 || port <= 0) {
            delete packet;
            ++rejected;
            return;
        }
        const Bytes data = packet->peekDataAsBytes()->getBytes();
        delete packet;
        const std::string msg(data.begin(), data.end());
        if (msg.find("\r\n\r\n") != msg.size()-4 || header(msg, "Content-Length") != "0" ||
            header(msg, "CSeq") != "1 OPTIONS") { ++rejected; return; }
        if (server) return respond(msg, source, port);
        if (!attempts || status || timedOut) return;
        const bool ok = msg.find("SIP/2.0 200 OK\r\n") == 0;
        if (source != peer || port != par("serverPort").intValue() ||
            (!ok && msg.find("SIP/2.0 503 Service Unavailable\r\n") != 0) ||
            header(msg, "Call-ID") != callId || header(msg, "From") != origin ||
            header(msg, "To").find(target + ";tag=") != 0 ||
            header(msg, "Via").find(via + "=") != 0) { ++rejected; return; }
        status = ok ? 200 : 503;
        cancelEvent(timer);
        recordScalar("sipResponseSeconds", (simTime() - started).dbl());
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
        recordScalar("sipRejected", rejected);
        if (server) recordScalar("sipResponsesSent", replies);
        else {
            recordScalar("sipOptionsSent", attempts);
            recordScalar("sipTimedOut", timedOut);
            if (status) recordScalar("sipStatusCode", status);
        }
        ApplicationBase::finish();
    }
  public:
    ~SimSip() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimSip);
