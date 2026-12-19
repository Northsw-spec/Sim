// SPDX-License-Identifier: LGPL-3.0-or-later
// Anonymous passive FTP, one binary RETR on a separate TCP connection.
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

class SimFtp final : public ApplicationBase, public TcpSocket::ICallback {
    TcpSocket socket;
    cMessage *timer = nullptr;
    bool server = false, complete = false, failed = false, connected = false;
    int status = 0;
    simtime_t started;
    std::string input;

    void sendText(const std::string& text) {
        auto packet = new Packet(server ? "FTP reply" : "FTP command");
        packet->insertAtBack(makeShared<BytesChunk>(std::vector<uint8_t>(text.begin(), text.end())));
        socket.send(packet);
    }
    void reject() {
        failed = true;
        socket.abort();
    }
    TcpSocket dataSocket;
    enum Phase { Greeting, User, Binary, Passive, Opening, Retrieve, Transfer, Quit, Done };
    Phase phase = Greeting;
    bool dataConnected = false, eof = false, finalReply = false;
    int received = 0;

    void openData(int port) {
        dataSocket.setOutputGate(gate("socketOut"));
        dataSocket.setCallback(this);
        dataSocket.bind(L3Address(Ipv4Address(par("localAddress").stringValue())), par("dataPort").intValue());
        if (server) dataSocket.listenOnce();
        else dataSocket.connect(L3Address(Ipv4Address(par("serverAddress").stringValue())), port);
    }
    void tryTransfer() {
        // RETR and the data handshake travel on different TCP connections.
        if (!server || phase != Transfer || !dataConnected) return;
        const int size = par("bodyBytes").intValue();
        if (size) {
            auto packet = new Packet("FTP file");
            packet->insertAtBack(makeShared<BytesChunk>(std::vector<uint8_t>(size, 0x41)));
            dataSocket.send(packet);
        }
        dataSocket.close();
        sendText("226 Transfer complete\r\n");
        status = 226;
        phase = Quit;
    }
    void command(const std::string& line) {
        if (phase == User && line == "USER anonymous") {
            sendText("230 Anonymous access granted\r\n");
            phase = Binary;
        }
        else if (phase == Binary && line == "TYPE I") {
            sendText("200 Binary mode\r\n");
            phase = Passive;
        }
        else if (phase == Passive && line == "EPSV") {
            openData(0);
            sendText("229 Entering Extended Passive Mode (|||" +
                     std::to_string(par("dataPort").intValue()) + "|)\r\n");
            phase = Retrieve;
        }
        else if (phase == Retrieve && line.find("RETR ") == 0) {
            if (line.substr(5) != par("path").stringValue()) {
                status = 550;
                sendText("550 File unavailable\r\n");
                phase = Quit;
                if (dataConnected) dataSocket.close();
                return;
            }
            sendText("150 Opening binary transfer\r\n");
            phase = Transfer;
            tryTransfer();
        }
        else if (phase == Quit && line == "QUIT") {
            sendText("221 Goodbye\r\n");
            phase = Done;
            complete = true;
            socket.close();
        }
        else reject();
    }
    void checkEof() {
        if (!failed && phase == Transfer && finalReply && eof) {
            recordScalar("ftpDownloadSeconds", (simTime()-started).dbl());
            sendText("QUIT\r\n");
            phase = Quit;
        }
    }
    void reply(const std::string& line) {
        if (line.size() < 4 || line[3] != ' ') return reject();
        const auto code = line.substr(0,3);
        if (phase == Greeting && code == "220") {
            sendText("USER anonymous\r\n");
            phase = User;
        }
        else if (phase == User && code == "230") {
            sendText("TYPE I\r\n");
            phase = Binary;
        }
        else if (phase == Binary && code == "200") {
            sendText("EPSV\r\n");
            phase = Passive;
        }
        else if (phase == Passive && code == "229") {
            const auto begin = line.find("(|||");
            if (begin == std::string::npos || line.size() <= begin+6 || line.substr(line.size()-2) != "|)")
                return reject();
            const auto digits = line.substr(begin+4, line.size()-begin-6);
            if (digits.size() > 5 || digits.find_first_not_of("0123456789") != std::string::npos)
                return reject();
            const int port = std::stoi(digits);
            if (port < 1 || port > 65535) return reject();
            phase = Opening;
            openData(port);
        }
        else if (phase == Retrieve && code == "150") phase = Transfer;
        else if (phase == Retrieve && code == "550") {
            status = 550;
            sendText("QUIT\r\n");
            phase = Quit;
        }
        else if (phase == Transfer && code == "226") {
            status = 226;
            finalReply = true;
            checkEof();
        }
        else if (phase == Quit && code == "221") {
            phase = Done;
            complete = true;
        }
        else reject();
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("ftp-connect");
            server = par("server").boolValue();
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        // A stopped/crashed session cannot reuse its INET connection ID.
        if (socket.getState() != TcpSocket::NOT_BOUND) socket.renewSocket();
        connected = complete = failed = false;
        input.clear();
        status = received = 0;
        phase = Greeting;
        dataConnected = eof = finalReply = false;
        if (dataSocket.getState() != TcpSocket::NOT_BOUND) dataSocket.renewSocket();
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(L3Address(Ipv4Address(par("localAddress").stringValue())), par("localPort").intValue());
        if (server) socket.listenOnce();
        else scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) {
            if (socket.belongsToSocket(msg)) socket.processMessage(msg);
            else if (dataSocket.belongsToSocket(msg)) dataSocket.processMessage(msg);
            else delete msg;
            return;
        }
        started = simTime();
        socket.connect(L3Address(Ipv4Address(par("serverAddress").stringValue())), par("serverPort").intValue());
    }
    void socketEstablished(TcpSocket *s) override {
        if (s == &dataSocket) {
            if (failed || !connected || s->getRemoteAddress() != socket.getRemoteAddress()) {
                s->abort();
                if (!failed && socket.getState() == TcpSocket::CONNECTED) reject();
                return;
            }
            dataConnected = true;
            if (server) {
                if (status == 550) dataSocket.close();
                else tryTransfer();
            }
            else {
                sendText(std::string("RETR ") + par("path").stringValue() + "\r\n");
                phase = Retrieve;
            }
            return;
        }
        connected = true;
        if (server) {
            sendText("220 FTP ready\r\n");
            phase = User;
        }
        else recordScalar("ftpConnectSeconds", (simTime()-started).dbl());
    }
    void socketDataArrived(TcpSocket *s, Packet *packet, bool) override {
        const auto chunk = packet->peekDataAsBytes();
        const auto& bytes = chunk->getBytes();
        delete packet;
        if (failed || complete) return;
        if (s == &dataSocket) {
            if (server || received + bytes.size() > 262144) return reject();
            received += bytes.size();
            return;
        }
        input.append(bytes.begin(), bytes.end());
        while (!failed && !complete) {
            auto end = input.find("\r\n");
            if (end == std::string::npos) {
                if (input.size() >= 512) reject();
                return;
            }
            if (end > 510) return reject();
            auto line = input.substr(0,end);
            input.erase(0,end+2);
            if (server) command(line);
            else reply(line);
        }
    }
    void socketAvailable(TcpSocket *s, TcpAvailableInfo *info) override { s->accept(info->getNewSocketId()); }
    void socketPeerClosed(TcpSocket *s) override {
        if (s == &dataSocket) {
            eof = true;
            if (!server) checkEof();
        }
        else if (!complete) failed = true;
        if (s->getState() == TcpSocket::PEER_CLOSED) s->close();
    }
    void socketFailure(TcpSocket *s, int code) override {
        failed = true;
        recordScalar(s == &dataSocket ? "ftpDataTcpError" : "ftpControlTcpError", code);
    }
    void socketStatusArrived(TcpSocket *, TcpStatusInfo *) override {}
    void socketClosed(TcpSocket *) override {}
    void socketDeleted(TcpSocket *) override {}
    void handleStopOperation(LifecycleOperation *) override {
        cancelEvent(timer);
        if (dataSocket.isOpen()) dataSocket.close();
        if (socket.isOpen()) socket.close();
        delayActiveOperationFinish(par("stopOperationTimeout"));
    }
    void handleCrashOperation(LifecycleOperation *operation) override {
        cancelEvent(timer);
        if (operation->getRootModule() != getContainingNode(this)) { socket.destroy(); if (dataSocket.isOpen()) dataSocket.destroy(); }
    }
    void finish() override {
        recordScalar("ftpConnected", connected);
        recordScalar("ftpFailed", failed);
        recordScalar("ftpDataConnected", dataConnected);
        recordScalar("ftpSessionComplete", complete);
        if (!server) {
            recordScalar("ftpReceivedBytes", received);
            recordScalar("ftpDownloadComplete", finalReply && eof && !failed);
        }
        if (status) recordScalar("ftpStatus", status);
        ApplicationBase::finish();
    }
  public:
    ~SimFtp() override {
        dataSocket.setCallback(nullptr);
        socket.setCallback(nullptr);
        if (timer) cancelAndDelete(timer);
    }
};

Define_Module(SimFtp);
