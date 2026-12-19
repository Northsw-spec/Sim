// SPDX-License-Identifier: LGPL-3.0-or-later
// Telnet NVT, server suppress-go-ahead and negotiated echo. No command execution.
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

class SimTelnet final : public ApplicationBase, public TcpSocket::ICallback {
    TcpSocket socket;
    cMessage *timer = nullptr;
    bool server = false, complete = false, failed = false, connected = false;
    bool echoReceived = false;
    simtime_t started;
    std::string input;

    void sendText(const std::string& text) {
        auto packet = new Packet(server ? "Telnet server" : "Telnet client");
        packet->insertAtBack(makeShared<BytesChunk>(std::vector<uint8_t>(text.begin(), text.end())));
        socket.send(packet);
    }
    void reject() {
        failed = true;
        socket.abort();
    }
    enum : uint8_t { TN_IAC=255, TN_WILL=251, TN_WONT=252, TN_DO=253, TN_DONT=254, TN_ECHO=1, TN_SGA=3 };
    bool echo = false, negotiated = false, suppress = false;
    int optionCommand = 0;
    bool escaped = false;
    simtime_t lineSent;

    void option(uint8_t verb, uint8_t code) {
        sendText(std::string{char(TN_IAC), char(verb), char(code)});
    }
    void negotiate(uint8_t verb, uint8_t code) {
        if (negotiated) return reject();
        if (!server && verb == TN_WILL && code == TN_SGA && !suppress) {
            suppress = true;
            option(TN_DO, TN_SGA);
        }
        else if (server && verb == TN_DO && code == TN_SGA && !suppress) {
            suppress = true;
            option(TN_WILL, TN_ECHO);
        }
        else if (!server && suppress && verb == TN_WILL && code == TN_ECHO) {
            echo = par("remoteEcho").boolValue();
            option(echo ? TN_DO : TN_DONT, TN_ECHO);
        }
        else if (server && suppress && code == TN_ECHO && (verb == TN_DO || verb == TN_DONT)) {
            echo = verb == TN_DO;
            negotiated = true;
            if (!echo) option(TN_WONT, TN_ECHO);
            sendText(std::string(par("banner").stringValue()) + "\r\n");
        }
        else if (!server && suppress && !echo && verb == TN_WONT && code == TN_ECHO) return;
        else reject();
    }
    void consume(uint8_t byte) {
        if (optionCommand) {
            const int verb = optionCommand;
            optionCommand = 0;
            return negotiate(verb, byte);
        }
        if (escaped) {
            escaped = false;
            if (byte < TN_WILL || byte > TN_DONT) return reject();
            optionCommand = byte;
            return;
        }
        if (byte == TN_IAC) { escaped = true; return; }
        if (!suppress || input.size() >= 258) return reject();
        input.push_back(char(byte));
        if (byte != 10) return;
        if (input.size()<2 || input[input.size()-2] != 13) return reject();
        const auto line = input.substr(0,input.size()-2);
        input.clear();
        if (server) {
            if (!negotiated) return reject();
            if (echo) sendText(line + "\r\n");
            recordScalar("telnetLineBytes", double(line.size()));
            sendText("Line received\r\n");
            complete = true;
            socket.close();
        }
        else if (!negotiated) {
            negotiated = true;
            lineSent = simTime();
            EV_INFO << "Telnet banner " << line << "\n";
            recordScalar("telnetReadySeconds", (lineSent-started).dbl());
            sendText(std::string(par("lineText").stringValue()) + "\r\n");
        }
        else if (echo && !echoReceived) {
            if (line != par("lineText").stringValue()) return reject();
            echoReceived = true;
            recordScalar("telnetEchoSeconds", (simTime()-lineSent).dbl());
        }
        else if (line == "Line received") {
            complete = true;
            recordScalar("telnetReplySeconds", (simTime()-lineSent).dbl());
        }
        else reject();
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("telnet-connect");
            server = par("server").boolValue();
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        // A stopped/crashed session cannot reuse its INET connection ID.
        if (socket.getState() != TcpSocket::NOT_BOUND) socket.renewSocket();
        connected = complete = failed = false;
        input.clear();
        echoReceived = echo = negotiated = suppress = escaped = false;
        optionCommand = 0;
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
        if (server) option(TN_WILL, TN_SGA);
        else recordScalar("telnetConnectSeconds", (simTime() - started).dbl());
    }
    void socketDataArrived(TcpSocket *, Packet *packet, bool) override {
        const auto chunk = packet->peekDataAsBytes();
        const auto& bytes = chunk->getBytes();
        delete packet;
        if (complete || failed) return;
        for (auto byte : bytes) {
            consume(byte);
            if (failed || complete) break;
        }
    }
    void socketAvailable(TcpSocket *s, TcpAvailableInfo *info) override { s->accept(info->getNewSocketId()); }
    void socketPeerClosed(TcpSocket *s) override {
        if (!complete) failed = true;
        if (s->getState() == TcpSocket::PEER_CLOSED) s->close();
    }
    void socketFailure(TcpSocket *, int code) override {
        failed = true;
        recordScalar("telnetTcpError", code);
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
        recordScalar("telnetConnected", connected);
        recordScalar("telnetFailed", failed);
        recordScalar("telnetSessionComplete", complete);
        if (negotiated) recordScalar("telnetRemoteEcho", echo);
        if (!server) recordScalar("telnetEchoReceived", echoReceived);
        ApplicationBase::finish();
    }
  public:
    ~SimTelnet() override {
        socket.setCallback(nullptr);
        if (timer) cancelAndDelete(timer);
    }
};

Define_Module(SimTelnet);
