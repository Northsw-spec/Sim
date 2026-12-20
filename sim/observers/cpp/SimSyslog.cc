// SPDX-License-Identifier: LGPL-3.0-or-later
// RFC 5424 version 1 over UDP, NILVALUE timestamp and structured data.
#include <sstream>
#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <vector>
#include "inet/applications/base/ApplicationBase.h"
#include "inet/common/ModuleAccess.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/transportlayer/contract/udp/UdpSocket.h"

using namespace inet;
using namespace omnetpp;

class SimSyslog final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    UdpSocket socket;
    cMessage *timer = nullptr;
    Ipv4Address serverAddress;
    int sent = 0, accepted = 0, filtered = 0, malformed = 0;
    std::array<int, 8> bySeverity{};
    cOutVector priorities{"syslogPriority"};

    static int parsePriority(const std::string& line) {
        const auto end = line.find('>');
        if (line.empty() || line.front() != '<' || end < 2 || end > 4 ||
                (end > 2 && line[1] == '0') || line.compare(end, 3, ">1 ") != 0)
            return -1;
        int pri = 0;
        for (size_t i = 1; i < end; ++i) {
            if (line[i] < '0' || line[i] > '9') return -1;
            pri = pri * 10 + line[i] - '0';
        }
        if (pri > 191) return -1;
        size_t pos = end + 3;
        // Only accept the supported header profile, with a nonempty MSG.
        const size_t limits[] = {1, 255, 48, 128, 32, 1};
        for (int i = 0; i < 6; ++i) {
            auto space = line.find(' ', pos);
            if (space == std::string::npos || space == pos || space - pos > limits[i]) return -1;
            if ((i == 0 || i == 5) && line[pos] != '-') return -1;
            pos = space + 1;
        }
        if (pos >= line.size() || !std::all_of(line.begin(), line.end(),
                [](unsigned char ch) { return ch >= 32 && ch <= 126; })) return -1;
        return pri;
    }

  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) timer = new cMessage("syslog-send");
    }
    void handleStartOperation(LifecycleOperation *) override {
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        const bool server = par("server").boolValue();
        socket.bind(server ? 514 : -1);
        if (!server && sent < par("messageCount").intValue()) {
            serverAddress = Ipv4Address(par("serverAddress").stringValue());
            const simtime_t start = par("startTime");
            scheduleAt(std::max(start, simTime()), timer);
        }
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) { socket.processMessage(msg); return; }
        const int priority = 8 * par("facility").intValue() + par("severity").intValue();
        std::ostringstream line;
        line << '<' << priority << ">1 - " << par("senderAddress").stringValue()
             << " Sim - event" << ++sent << " - " << par("messageText").stringValue();
        const auto text = line.str();
        auto packet = new Packet("Syslog");
        packet->insertAtBack(makeShared<BytesChunk>(Bytes(text.begin(), text.end())));
        socket.sendTo(packet, L3Address(serverAddress), 514);
        if (sent < par("messageCount").intValue()) scheduleAfter(1, timer);
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        if (!par("server").boolValue()) { delete packet; return; }
        if (packet->getDataLength() > B(480) || packet->getDataLength() < B(1)) {
            ++malformed;
            delete packet;
            return;
        }
        const Bytes data = packet->peekDataAsBytes()->getBytes();
        delete packet;
        const std::string line(data.begin(), data.end());
        const int priority = parsePriority(line);
        if (priority < 0) { ++malformed; return; }
        priorities.record(priority);
        const int severity = priority % 8;
        ++bySeverity[severity];
        if (severity > par("maxSeverity").intValue()) { ++filtered; return; }
        ++accepted;
        EV_INFO << "Syslog " << line << "\n";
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
            recordScalar("syslogAccepted", accepted);
            recordScalar("syslogFiltered", filtered);
            recordScalar("syslogMalformed", malformed);
            for (size_t i = 0; i < bySeverity.size(); ++i)
                recordScalar(("syslogReceivedSeverity" + std::to_string(i)).c_str(), bySeverity[i]);
        }
        else recordScalar("syslogSent", sent);
        ApplicationBase::finish();
    }
  public:
    ~SimSyslog() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimSyslog);
