// SPDX-License-Identifier: LGPL-3.0-or-later
// Single SMTP envelope and a single-line text message over INET TCP.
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

class SimSmtp final : public ApplicationBase, public TcpSocket::ICallback {
    TcpSocket socket;
    cMessage *timer = nullptr;
    bool server = false, complete = false, failed = false, connected = false;
    int status = 0;
    simtime_t started;
    std::string input;

    void sendText(const std::string& text) {
        auto packet = new Packet(server ? "SMTP reply" : "SMTP command");
        packet->insertAtBack(makeShared<BytesChunk>(std::vector<uint8_t>(text.begin(), text.end())));
        socket.send(packet);
    }
    void reject() {
        failed = true;
        socket.abort();
    }
    enum Step { Greeting, Hello, Sender, Recipient, Data, Body, Quit, Done };
    Step step = Greeting;
    int bodyLines = 0, bodyBytes = 0;

    void command(const std::string& line) {
        if (step == Body) {
            if (line == ".") {
                if (!bodyLines) { reject(); return; }
                status = 250;
                sendText("250 Message accepted\r\n");
                step = Quit;
            }
            else {
                if (++bodyLines > 16 || (!line.empty() && line[0] == '.' && line.find("..") != 0)) { reject(); return; }
                bodyBytes += int(line.size()) + 2 - (!line.empty() && line[0] == '.');
            }
        }
        else if (step == Hello && line.find("EHLO [") == 0 && line.back() == ']') {
            sendText("250 [" + std::string(par("localAddress").stringValue()) + "]\r\n");
            step = Sender;
        }
        else if (step == Sender && line.find("MAIL FROM:<") == 0 && line.back() == '>') {
            sendText("250 Sender OK\r\n");
            step = Recipient;
        }
        else if (step == Recipient && line.find("RCPT TO:<") == 0 && line.back() == '>') {
            if (line == "RCPT TO:<" + std::string(par("mailbox").stringValue()) + ">") {
                sendText("250 Recipient OK\r\n");
                step = Data;
            }
            else {
                status = 550;
                sendText("550 No such mailbox\r\n");
                step = Quit;
            }
        }
        else if (step == Data && line == "DATA") {
            sendText("354 End with <CRLF>.<CRLF>\r\n");
            step = Body;
        }
        else if (step == Quit && line == "QUIT") {
            sendText("221 Closing connection\r\n");
            complete = true;
            step = Done;
            socket.close();
        }
        else reject();
    }
    void reply(const std::string& line) {
        if (line.size() < 4 || line[3] != ' ') { reject(); return; }
        const auto code = line.substr(0, 3);
        const std::string from = par("senderAddress").stringValue();
        const std::string to = par("mailbox").stringValue();
        if (step == Greeting && code == "220") {
            sendText("EHLO [" + std::string(par("localAddress").stringValue()) + "]\r\n");
            step = Hello;
        }
        else if (step == Hello && code == "250") {
            sendText("MAIL FROM:<" + from + ">\r\n");
            step = Sender;
        }
        else if (step == Sender && code == "250") {
            sendText("RCPT TO:<" + to + ">\r\n");
            step = Recipient;
        }
        else if (step == Recipient && code == "250") {
            sendText("DATA\r\n");
            step = Data;
        }
        else if (step == Data && code == "354") {
            std::string text = par("messageText").stringValue();
            if (!text.empty() && text.front() == '.') text.insert(0, ".");
            sendText("From: " + from + "\r\nTo: " + to + "\r\n\r\n" + text + "\r\n.\r\n");
            step = Body;
        }
        else if ((step == Body && code == "250") || (step == Recipient && code == "550")) {
            status = step == Body ? 250 : 550;
            recordScalar("smtpDecisionSeconds", (simTime() - started).dbl());
            sendText("QUIT\r\n");
            step = Quit;
        }
        else if (step == Quit && code == "221") {
            complete = true;
            step = Done;
        }
        else reject();
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("smtp-connect");
            server = par("server").boolValue();
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        // A stopped/crashed session cannot reuse its INET connection ID.
        if (socket.getState() != TcpSocket::NOT_BOUND) socket.renewSocket();
        connected = complete = failed = false;
        input.clear();
        status = bodyLines = bodyBytes = 0;
        step = Greeting;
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
        if (server) {
            step = Hello;
            sendText("220 [" + std::string(par("localAddress").stringValue()) + "] SMTP ready\r\n");
        }
        else recordScalar("smtpConnectSeconds", (simTime() - started).dbl());
    }
    void socketDataArrived(TcpSocket *, Packet *packet, bool) override {
        const auto chunk = packet->peekDataAsBytes();
        const auto& bytes = chunk->getBytes();
        delete packet;
        if (complete || failed) return;
        input.append(bytes.begin(), bytes.end());
        while (!failed && !complete) {
            const size_t end = input.find("\r\n");
            const size_t limit = step == Body && server ? 1000 : 512;
            if (end == std::string::npos) {
                if (input.size() >= limit) reject();
                return;
            }
            if (end + 2 > limit) { reject(); return; }
            const auto line = input.substr(0, end);
            input.erase(0, end + 2);
            if (server) command(line);
            else reply(line);
        }
    }
    void socketAvailable(TcpSocket *s, TcpAvailableInfo *info) override { s->accept(info->getNewSocketId()); }
    void socketPeerClosed(TcpSocket *s) override {
        if (!complete) failed = true;
        if (s->getState() == TcpSocket::PEER_CLOSED) s->close();
    }
    void socketFailure(TcpSocket *, int code) override {
        failed = true;
        recordScalar("smtpTcpError", code);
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
        recordScalar("smtpConnected", connected);
        recordScalar("smtpFailed", failed);
        recordScalar("smtpSessionComplete", complete);
        if (server && status == 250) recordScalar("smtpMessageBytes", bodyBytes);
        if (status) recordScalar("smtpStatus", status);
        ApplicationBase::finish();
    }
  public:
    ~SimSmtp() override {
        socket.setCallback(nullptr);
        if (timer) cancelAndDelete(timer);
    }
};

Define_Module(SimSmtp);
