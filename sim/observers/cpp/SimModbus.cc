// SPDX-License-Identifier: LGPL-3.0-or-later
// Modbus TCP function 03, one read per connection.
#include <algorithm>
#include <cstdint>
#include <string>
#include <sstream>
#include <vector>
#include "inet/applications/base/ApplicationBase.h"
#include "inet/common/ModuleAccess.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/transportlayer/contract/tcp/TcpSocket.h"
#include "inet/transportlayer/contract/tcp/TcpCommand_m.h"

using namespace inet;
using namespace omnetpp;

class SimModbus final : public ApplicationBase, public TcpSocket::ICallback {
    TcpSocket socket;
    cMessage *timer = nullptr;
    bool server = false, complete = false, failed = false, connected = false;
    using Bytes = std::vector<uint8_t>;
    simtime_t started, requested;
    Bytes input;
    int exception = 0;
    uint16_t transaction = 0;

    static int word(const Bytes& data, size_t i) {
        return data[i] * 256 + data[i+1];
    }
    static void appendWord(Bytes& data, int value) {
        data.push_back(uint8_t(value >> 8));
        data.push_back(uint8_t(value));
    }
    void sendPdu(const Bytes& pdu) {
        Bytes data;
        appendWord(data, transaction);
        appendWord(data, 0);
        appendWord(data, 1 + pdu.size());
        data.push_back(255); // Direct TCP endpoint, no serial gateway
        data.insert(data.end(), pdu.begin(), pdu.end());
        auto packet = new Packet(server ? "Modbus response" : "Read Holding Registers");
        packet->insertAtBack(makeShared<BytesChunk>(data));
        socket.send(packet);
    }
    void reject() {
        failed = true;
        socket.abort();
    }
    void respond() {
        if (input.size() != 12 || input[7] != 3) return reject();
        transaction = word(input, 0);
        const int offset = word(input, 8) - par("registerAddress").intValue();
        const int count = word(input, 10);
        std::istringstream values(par("registerValues").stringValue());
        std::vector<int> registers;
        std::string token;
        while (std::getline(values, token, ',')) registers.push_back(std::stoi(token));
        if (count < 1 || count > 125) exception = 3;
        else if (offset < 0 || offset + count > int(registers.size())) exception = 2;
        if (exception) sendPdu({0x83, uint8_t(exception)});
        else {
            Bytes pdu{3, uint8_t(count * 2)};
            for (int i = 0; i < count; ++i) appendWord(pdu, registers[offset + i]);
            sendPdu(pdu);
        }
        complete = true;
    }
    void receiveResponse() {
        if (word(input, 0) != transaction) return reject();
        int count = par("quantity").intValue();
        if (input[7] == 0x83 && input.size() == 9 && (input[8] == 2 || input[8] == 3))
            exception = input[8];
        else if (input[7] == 3 && input.size() == size_t(9 + 2 * count) && input[8] == 2 * count) {
            for (int i = 0; i < count; ++i) {
                auto name = "modbusRegister" + std::to_string(par("registerAddress").intValue() + i);
                recordScalar(name.c_str(), word(input, 9 + 2*i));
            }
        }
        else return reject();
        recordScalar("modbusResponseSeconds", (simTime() - requested).dbl());
        complete = true;
        socket.close();
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("modbus-connect");
            server = par("server").boolValue();
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        // A stopped/crashed session cannot reuse its INET connection ID.
        if (socket.getState() != TcpSocket::NOT_BOUND) socket.renewSocket();
        connected = complete = failed = false;
        input.clear();
        exception = 0;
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
        recordScalar("modbusConnectSeconds", (simTime() - started).dbl());
        transaction = uint16_t(intuniform(0,65535));
        requested = simTime();
        Bytes pdu{3};
        appendWord(pdu, par("registerAddress").intValue());
        appendWord(pdu, par("quantity").intValue());
        sendPdu(pdu);
    }
    void socketDataArrived(TcpSocket *, Packet *packet, bool) override {
        const auto chunk = packet->peekDataAsBytes();
        const auto& bytes = chunk->getBytes();
        delete packet;
        if (complete || failed) return;
        if (input.size() + bytes.size() > 260) return reject();
        input.insert(input.end(), bytes.begin(), bytes.end());
        if (input.size() < 7) return;
        const size_t length = word(input, 4);
        if (word(input, 2) != 0 || input[6] != 255 || length < 2 || length > 254 ||
            input.size() > length + 6) return reject();
        if (input.size() < length + 6) return;
        if (server) respond();
        else receiveResponse();
    }
    void socketAvailable(TcpSocket *s, TcpAvailableInfo *info) override { s->accept(info->getNewSocketId()); }
    void socketPeerClosed(TcpSocket *s) override {
        if (!complete) failed = true;
        if (s->getState() == TcpSocket::PEER_CLOSED) s->close();
    }
    void socketFailure(TcpSocket *, int code) override {
        failed = true;
        recordScalar("modbusTcpError", code);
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
        recordScalar("modbusConnected", connected);
        recordScalar("modbusFailed", failed);
        recordScalar("modbusTransactionComplete", complete);
        if (complete) recordScalar("modbusExceptionCode", exception);
        ApplicationBase::finish();
    }
  public:
    ~SimModbus() override {
        socket.setCallback(nullptr);
        if (timer) cancelAndDelete(timer);
    }
};

Define_Module(SimModbus);
