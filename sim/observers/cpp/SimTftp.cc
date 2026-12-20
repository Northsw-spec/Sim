// SPDX-License-Identifier: LGPL-3.0-or-later
// One RFC 1350 octet read per server. No access to the host filesystem.
#include <algorithm>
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

class SimTftp final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    enum State { IDLE, WAIT_DATA, WAIT_ACK, COMPLETE, FAILED };
    State state = IDLE;
    UdpSocket listener, transfer;
    cMessage *timer = nullptr;
    L3Address peer;
    int port = 69, block = 1, retries = 0, retransmissions = 0;
    int received = 0, errorCode = -1;
    Bytes last, content;
    cOutVector progress{"tftpReceivedBytes"};

    void openSocket(UdpSocket& s, int localPort) {
        s.setOutputGate(gate("socketOut"));
        s.setCallback(this);
        s.bind(localPort);
    }

    void sendBytes(const Bytes& data, const L3Address& address, int tid) {
        auto packet = new Packet("TFTP");
        packet->insertAtBack(makeShared<BytesChunk>(data));
        transfer.sendTo(packet, address, tid);
    }

    void exchange(Bytes data, State waiting) {
        cancelEvent(timer);
        last = std::move(data);
        state = waiting;
        retries = 0;
        sendBytes(last, peer, port);
        scheduleAfter(1, timer);
    }

    void sendBlock() {
        auto first = content.begin() + (block - 1) * 512;
        Bytes data{0, 3, uint8_t(block >> 8), uint8_t(block)};
        data.insert(data.end(), first, first + std::min<size_t>(512, content.end() - first));
        exchange(std::move(data), WAIT_ACK);
    }

    void readRequest(const Bytes& data, const L3Address& source, int tid) {
        if (state != IDLE || data.size() < 10 || data[0] || data[1] != 1) return;
        const auto end = std::find(data.begin() + 2, data.end(), 0);
        if (end == data.begin() + 2 || data.end() - end != 7 ||
                std::string(end + 1, data.end()) != std::string("octet\0", 6)) return;
        if (std::string(data.begin() + 2, end) != par("fileName").stringValue()) {
            sendBytes({0,5,0,1,'N','o','t',' ','f','o','u','n','d',0}, source, tid);
            errorCode = 1;
            return;
        }
        errorCode = -1;
        peer = source;
        port = tid;
        const std::string text = par("fileText").stringValue();
        content.assign(text.begin(), text.end());
        sendBlock();
    }

  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) timer = new cMessage("tftp-start-or-retry");
    }
    void handleStartOperation(LifecycleOperation *) override {
        if (state == COMPLETE || state == FAILED) return;
        // A new ephemeral transfer port requires a fresh RRQ and block sequence.
        state = IDLE;
        port = 69;
        block = 1;
        received = retries = 0;
        errorCode = -1;
        last.clear();
        content.clear();
        openSocket(transfer, -1);
        if (par("server").boolValue()) openSocket(listener, 69);
        else {
            peer = L3Address(Ipv4Address(par("serverAddress").stringValue()));
            const simtime_t start = par("startTime");
            scheduleAt(std::max(start, simTime()), timer);
        }
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) {
            if (par("server").boolValue() && listener.belongsToSocket(msg))
                listener.processMessage(msg);
            else transfer.processMessage(msg);
            return;
        }
        if (state == IDLE) {
            const std::string name = par("fileName").stringValue();
            Bytes request{0,1};
            request.insert(request.end(), name.begin(), name.end());
            request.insert(request.end(), {0,'o','c','t','e','t',0});
            exchange(std::move(request), WAIT_DATA);
        }
        else if (retries == 3) state = FAILED;
        else {
            ++retries;
            ++retransmissions;
            sendBytes(last, peer, port);
            scheduleAfter(1 << retries, timer);
        }
    }
    void socketDataArrived(UdpSocket *socket, Packet *packet) override {
        const auto source = packet->getTag<L3AddressInd>()->getSrcAddress();
        const int tid = packet->getTag<L4PortInd>()->getSrcPort();
        if (tid <= 0 || packet->getDataLength() < B(4) || packet->getDataLength() > B(516)) {
            delete packet;
            return;
        }
        const Bytes data = packet->peekDataAsBytes()->getBytes();
        delete packet;
        if (socket == &listener) return readRequest(data, source, tid);
        if (state == IDLE || state == FAILED || data[0]) return;
        if (source != peer || (port != 69 && tid != port)) {
            if (data[1] != 5) sendBytes({0,5,0,5,'T','I','D',0}, source, tid);
            return;
        }
        const int number = data[2] * 256 + data[3];
        if (data[1] == 5 && state != COMPLETE && data.size() >= 5 && !data.back()) {
            cancelEvent(timer);
            errorCode = number;
            state = FAILED;
            return;
        }
        if (state == WAIT_ACK && data[1] == 4 && data.size() == 4 && number == block) {
            cancelEvent(timer);
            if (last.size() < 516) state = COMPLETE;
            else { ++block; sendBlock(); }
        }
        else if (!par("server").boolValue() && data[1] == 3 && tid != 69) {
            if (block > 1 && number == block - 1) {
                sendBytes(last, peer, port);
                return;
            }
            if (state != WAIT_DATA || number != block) return;
            port = tid;
            received += int(data.size()) - 4;
            progress.record(received);
            ++block;
            Bytes ack{0,4,data[2],data[3]};
            if (data.size() == 516) exchange(std::move(ack), WAIT_DATA);
            else {
                cancelEvent(timer);
                last = ack;
                sendBytes(last, peer, port);
                state = COMPLETE;
            }
        }
    }
    void socketErrorArrived(UdpSocket *, Indication *indication) override { delete indication; }
    void socketClosed(UdpSocket *) override {}
    void handleStopOperation(LifecycleOperation *) override {
        cancelEvent(timer);
        if (par("server").boolValue()) listener.close();
        transfer.close();
        delayActiveOperationFinish(par("stopOperationTimeout"));
    }
    void handleCrashOperation(LifecycleOperation *operation) override {
        cancelEvent(timer);
        if (operation->getRootModule() != getContainingNode(this)) {
            if (par("server").boolValue()) listener.destroy();
            transfer.destroy();
        }
    }
    void finish() override {
        recordScalar("tftpCompleted", state == COMPLETE);
        recordScalar("tftpTimedOut", state == FAILED && errorCode < 0);
        recordScalar("tftpErrorCode", errorCode);
        recordScalar("tftpRetransmissions", retransmissions);
        if (!par("server").boolValue()) recordScalar("tftpBytesReceived", received);
        ApplicationBase::finish();
    }
  public:
    ~SimTftp() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimTftp);
