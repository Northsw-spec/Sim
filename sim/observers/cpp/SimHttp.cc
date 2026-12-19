// SPDX-License-Identifier: LGPL-3.0-or-later
// One HTTP/1.1 GET per connection, fixed length response, no pipelining.
#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>
#include "inet/applications/base/ApplicationBase.h"
#include "inet/common/ModuleAccess.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/transportlayer/contract/tcp/TcpSocket.h"
#include "inet/transportlayer/contract/tcp/TcpCommand_m.h"

using namespace inet;
using namespace omnetpp;

class SimHttp final : public ApplicationBase, public TcpSocket::ICallback {
    TcpSocket socket;
    cMessage *timer = nullptr;
    bool server = false, complete = false, failed = false, connected = false;
    int status = 0;
    simtime_t started;
    std::string input;

    void sendText(const std::string& text) {
        auto packet = new Packet(server ? "HTTP response" : "HTTP GET");
        packet->insertAtBack(makeShared<BytesChunk>(std::vector<uint8_t>(text.begin(), text.end())));
        socket.send(packet);
    }
    void reject() {
        failed = true;
        socket.abort();
    }
    void respond(size_t end) {
        auto line = input.find("\r\n");
        if (input.size() != end + 4 || line < 14 || input.compare(0, 5, "GET /") ||
            input.compare(line - 9, 9, " HTTP/1.1") || input.find("\r\nHost: ") != line) {
            reject();
            return;
        }
        const bool found = input.substr(4, line - 13) == par("path").stringValue();
        const std::string body = found ? std::string(par("bodyBytes").intValue(), 'x') : "Not Found";
        status = found ? 200 : 404;
        sendText(std::string(found ? "HTTP/1.1 200 OK" : "HTTP/1.1 404 Not Found") +
                 "\r\nContent-Type: text/plain\r\nContent-Length: " + std::to_string(body.size()) +
                 "\r\nConnection: close\r\n\r\n" + body);
        complete = true;
        socket.close();
    }
    void receiveResponse(size_t end) {
        auto prefix = input.find("\r\nContent-Length: ");
        if (prefix == std::string::npos || prefix >= end) { reject(); return; }
        prefix += std::string("\r\nContent-Length: ").size();
        const auto length = input.substr(prefix, input.find("\r\n", prefix) - prefix);
        if (length.empty() || length.size() > 6 || length.find_first_not_of("0123456789") != std::string::npos) {
            reject();
            return;
        }
        const auto bytes = std::stoul(length);
        if (bytes > 262144 || input.size() > end + 4 + bytes) { reject(); return; }
        if (input.size() < end + 4 + bytes) return;
        if (input.find("HTTP/1.1 200 OK\r\n") == 0) status = 200;
        else if (input.find("HTTP/1.1 404 Not Found\r\n") == 0) status = 404;
        else { reject(); return; }
        complete = true;
        recordScalar("httpBodyBytes", double(bytes));
        recordScalar("httpTotalSeconds", (simTime() - started).dbl());
    }

  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("http-connect");
            server = par("server").boolValue();
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        // A stopped/crashed session cannot reuse its INET connection ID.
        if (socket.getState() != TcpSocket::NOT_BOUND) socket.renewSocket();
        connected = complete = failed = false;
        input.clear();
        status = 0;
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(L3Address(Ipv4Address(par("localAddress").stringValue())), par("localPort").intValue());
        if (server) socket.listenOnce();
        else scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) {
            if (socket.belongsToSocket(msg)) socket.processMessage(msg);
            else delete msg; // Late indication for a previous connection.
            return;
        }
        started = simTime();
        socket.connect(L3Address(Ipv4Address(par("serverAddress").stringValue())), par("serverPort").intValue());
    }
    void socketEstablished(TcpSocket *) override {
        connected = true;
        if (server) return;
        recordScalar("httpConnectSeconds", (simTime() - started).dbl());
        sendText(std::string("GET ") + par("path").stringValue() + " HTTP/1.1\r\nHost: " +
                 par("serverAddress").stringValue() + ":" + std::to_string(par("serverPort").intValue()) +
                 "\r\nConnection: close\r\n\r\n");
    }
    void socketDataArrived(TcpSocket *, Packet *packet, bool) override {
        const auto chunk = packet->peekDataAsBytes();
        const auto& bytes = chunk->getBytes();
        delete packet;
        if (complete || failed) return;
        if (!server && input.empty()) recordScalar("httpFirstByteSeconds", (simTime() - started).dbl());
        if (input.size() + bytes.size() > 262144 + 4096) { reject(); return; }
        input.append(bytes.begin(), bytes.end());
        auto end = input.find("\r\n\r\n");
        if (end == std::string::npos) {
            if (input.size() > 4096) reject();
            return;
        }
        if (end > 4092) { reject(); return; }
        if (server) respond(end);
        else receiveResponse(end);
    }
    void socketAvailable(TcpSocket *s, TcpAvailableInfo *info) override { s->accept(info->getNewSocketId()); }
    void socketPeerClosed(TcpSocket *s) override {
        if (!complete) failed = true;
        if (s->getState() == TcpSocket::PEER_CLOSED) s->close();
    }
    void socketFailure(TcpSocket *, int code) override {
        failed = true;
        recordScalar("httpTcpError", code);
    }
    void socketStatusArrived(TcpSocket *, TcpStatusInfo *) override {}
    void socketClosed(TcpSocket *) override {}
    void socketDeleted(TcpSocket *) override {}
    void handleStopOperation(LifecycleOperation *) override {
        cancelEvent(timer);
        if (socket.isOpen()) socket.close();
        delayActiveOperationFinish(par("stopOperationTimeout"));
    }
    void handleCrashOperation(LifecycleOperation *operation) override {
        cancelEvent(timer);
        if (operation->getRootModule() != getContainingNode(this)) socket.destroy();
    }
    void finish() override {
        recordScalar("httpConnected", connected);
        recordScalar("httpFailed", failed);
        recordScalar(server ? "httpResponseSent" : "httpResponseComplete", complete);
        if (status) recordScalar("httpStatus", status);
        ApplicationBase::finish();
    }
  public:
    ~SimHttp() override {
        socket.setCallback(nullptr);
        if (timer) cancelAndDelete(timer);
    }
};

Define_Module(SimHttp);
