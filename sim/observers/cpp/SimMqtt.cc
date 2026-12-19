// SPDX-License-Identifier: LGPL-3.0-or-later
// MQTT 3.1.1 clean session, exact subscription at QoS 0 and one QoS 1 publication.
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

class SimMqtt final : public ApplicationBase, public TcpSocket::ICallback {
    TcpSocket socket;
    cMessage *timer = nullptr;
    bool server = false, complete = false, failed = false, connected = false;
    using Bytes = std::vector<uint8_t>;
    enum Phase { Connect, Subscribe, Publish, Disconnect };
    Phase phase = Connect;
    simtime_t started, published;
    Bytes input;
    std::string subscription;
    bool acknowledged = false, delivered = false;

    static Bytes field(const std::string& value) {
        Bytes out{uint8_t(value.size() >> 8), uint8_t(value.size())};
        out.insert(out.end(), value.begin(), value.end());
        return out;
    }
    static bool readField(const Bytes& data, size_t& pos, std::string& value) {
        if (pos + 2 > data.size()) return false;
        size_t length = data[pos] * 256 + data[pos + 1];
        pos += 2;
        if (!length || pos + length > data.size()) return false;
        value.assign(data.begin() + pos, data.begin() + pos + length);
        pos += length;
        return true;
    }
    void frame(uint8_t type, const Bytes& body) {
        Bytes data{type};
        size_t remaining = body.size();
        do {
            uint8_t digit = remaining % 128;
            remaining /= 128;
            data.push_back(remaining ? digit | 128 : digit);
        } while (remaining);
        data.insert(data.end(), body.begin(), body.end());
        auto packet = new Packet("MQTT");
        packet->insertAtBack(makeShared<BytesChunk>(data));
        socket.send(packet);
    }
    void reject() {
        failed = true;
        socket.abort();
    }
    void brokerFrame(uint8_t type, const Bytes& body) {
        size_t pos = 0;
        std::string value;
        if (phase == Connect && type == 0x10) {
            const Bytes prefix{0,4,'M','Q','T','T',4,2,0,0};
            pos = prefix.size();
            if (body.size() < pos || !std::equal(prefix.begin(), prefix.end(), body.begin()) ||
                !readField(body, pos, value) || pos != body.size()) return reject();
            frame(0x20, {0,0});
            phase = Subscribe;
        }
        else if (phase == Subscribe && type == 0x82) {
            pos = 2;
            if (!readField(body, pos, subscription) || pos + 1 != body.size() || body[pos] ||
                (!body[0] && !body[1])) return reject();
            frame(0x90, {body[0],body[1],0});
            phase = Publish;
        }
        else if (phase == Publish && type == 0x32) {
            if (!readField(body, pos, value) || pos + 2 > body.size() ||
                (!body[pos] && !body[pos+1])) return reject();
            if (value == subscription) {
                Bytes outgoing = field(value);
                outgoing.insert(outgoing.end(), body.begin() + pos + 2, body.end());
                frame(0x30, outgoing);
                delivered = true;
            }
            frame(0x40, {body[pos],body[pos+1]});
            phase = Disconnect;
        }
        else if (phase == Disconnect && type == 0xe0 && body.empty()) complete = true;
        else reject();
    }
    void clientFrame(uint8_t type, const Bytes& body) {
        if (phase == Connect && type == 0x20 && body == Bytes{0,0}) {
            Bytes sub = field(par("subscription").stringValue());
            sub.insert(sub.begin(), {0,1});
            sub.push_back(0);
            frame(0x82, sub);
            phase = Subscribe;
        }
        else if (phase == Subscribe && type == 0x90 && body == Bytes{0,1,0}) {
            Bytes pub = field(par("topic").stringValue());
            pub.insert(pub.end(), {0,2});
            const std::string text = par("payload").stringValue();
            pub.insert(pub.end(), text.begin(), text.end());
            published = simTime();
            frame(0x32, pub);
            phase = Publish;
        }
        else if (phase == Publish && type == 0x30 && !delivered) {
            size_t pos = 0;
            std::string topic;
            if (!readField(body, pos, topic) || topic != par("subscription").stringValue() ||
                topic != par("topic").stringValue() ||
                std::string(body.begin()+pos, body.end()) != par("payload").stringValue()) return reject();
            delivered = true;
            recordScalar("mqttDeliverySeconds", (simTime() - published).dbl());
        }
        else if (phase == Publish && type == 0x40 && body == Bytes{0,2}) {
            acknowledged = complete = true;
            recordScalar("mqttPubackSeconds", (simTime() - published).dbl());
            frame(0xe0, {});
            socket.close();
        }
        else reject();
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("mqtt-connect");
            server = par("server").boolValue();
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        // A stopped/crashed session cannot reuse its INET connection ID.
        if (socket.getState() != TcpSocket::NOT_BOUND) socket.renewSocket();
        connected = complete = failed = false;
        input.clear();
        phase = Connect;
        subscription.clear();
        acknowledged = delivered = false;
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
        recordScalar("mqttConnectSeconds", (simTime() - started).dbl());
        Bytes connectBody{0,4,'M','Q','T','T',4,2,0,0};
        const auto id = field(par("clientId").stringValue());
        connectBody.insert(connectBody.end(), id.begin(), id.end());
        frame(0x10, connectBody);
    }
    void socketDataArrived(TcpSocket *, Packet *packet, bool) override {
        const auto chunk = packet->peekDataAsBytes();
        const auto& bytes = chunk->getBytes();
        delete packet;
        if (input.size() + bytes.size() > 8192) return reject();
        input.insert(input.end(), bytes.begin(), bytes.end());
        while (!input.empty() && !failed && !complete) {
            size_t pos = 1, length = 0, scale = 1;
            for (;;) {
                if (pos == input.size()) return;
                uint8_t digit = input[pos++];
                length += (digit & 127) * scale;
                if (length > 4096) return reject();
                if (!(digit & 128)) break;
                if (scale >= 128) return reject();
                scale *= 128;
            }
            if (input.size() < pos + length) return;
            uint8_t type = input.front();
            Bytes body(input.begin() + pos, input.begin() + pos + length);
            input.erase(input.begin(), input.begin() + pos + length);
            if (server) brokerFrame(type, body);
            else clientFrame(type, body);
        }
    }
    void socketAvailable(TcpSocket *s, TcpAvailableInfo *info) override { s->accept(info->getNewSocketId()); }
    void socketPeerClosed(TcpSocket *s) override {
        if (!complete) failed = true;
        if (s->getState() == TcpSocket::PEER_CLOSED) s->close();
    }
    void socketFailure(TcpSocket *, int code) override {
        failed = true;
        recordScalar("mqttTcpError", code);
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
        recordScalar("mqttConnected", connected);
        recordScalar("mqttFailed", failed);
        recordScalar("mqttSessionComplete", complete);
        recordScalar(server ? "mqttForwarded" : "mqttDelivered", delivered);
        if (!server) recordScalar("mqttAcknowledged", acknowledged);
        ApplicationBase::finish();
    }
  public:
    ~SimMqtt() override {
        socket.setCallback(nullptr);
        if (timer) cancelAndDelete(timer);
    }
};

Define_Module(SimMqtt);
