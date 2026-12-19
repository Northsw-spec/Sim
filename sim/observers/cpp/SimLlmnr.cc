// SPDX-License-Identifier: LGPL-3.0-or-later
// LLMNR single-label IPv4 multicast question and unicast A response.
#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>
#include "inet/applications/base/ApplicationBase.h"
#include "inet/common/ModuleAccess.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/networklayer/common/NetworkInterface.h"
#include "inet/networklayer/contract/IInterfaceTable.h"
#include "inet/networklayer/common/L3AddressTag_m.h"
#include "inet/transportlayer/common/L4PortTag_m.h"
#include "inet/transportlayer/contract/udp/UdpSocket.h"

using namespace inet;
using namespace omnetpp;

class SimLlmnr final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    UdpSocket socket;
    L3Address group;
    cMessage *timer = nullptr;
    Bytes question, answer;
    bool responder = false, resolved = false, timedOut = false;
    int sent = 0, matched = 0;
    simtime_t firstQuery;

    void buildMessages() {
        const std::string name = par("hostLabel").stringValue();
        Bytes qname{uint8_t(name.size())};
        qname.insert(qname.end(), name.begin(), name.end());
        qname.push_back(0);
        question = {0,0,0,0,0,1,0,0,0,0,0,0};
        question.insert(question.end(), qname.begin(), qname.end());
        question.insert(question.end(), {0,1,0,1});
        if (!responder) {
            const int transaction = intuniform(0, 65535);
            question[0] = uint8_t(transaction >> 8);
            question[1] = uint8_t(transaction);
        }
        answer = question;
        answer[2] = 0x80;
        answer[7] = 1;
        // Name pointer to the question, IN A, TTL 30 seconds.
        answer.insert(answer.end(), {0xc0,12,0,1,0,1,0,0,0,30,0,4});
        if (responder) {
            uint32_t address = Ipv4Address(par("localAddress").stringValue()).getInt();
            for (int shift = 24; shift >= 0; shift -= 8)
                answer.push_back(uint8_t(address >> shift));
        }
    }

  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("llmnr-timer");
            group = L3Address(Ipv4Address("224.0.0.252"));
            responder = par("responder").boolValue();
            buildMessages();
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        auto table = getModuleFromPar<IInterfaceTable>(par("interfaceTableModule"), this);
        auto ie = table->findInterfaceByName(par("interfaceName").stringValue());
        if (!ie) throw cRuntimeError("Missing LLMNR Ethernet interface");
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(responder ? 5355 : -1);
        socket.setTimeToLive(1);
        socket.setMulticastOutputInterface(ie->getInterfaceId());
        if (responder) socket.joinMulticastGroup(group, ie->getInterfaceId());
        if (!responder && !resolved && !timedOut)
            scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) { socket.processMessage(msg); return; }
        if (sent >= 3) { timedOut = true; return; }
        if (!sent) firstQuery = simTime();
        auto packet = new Packet("LLMNR A question");
        packet->insertAtBack(makeShared<BytesChunk>(question));
        socket.sendTo(packet, group, 5355);
        ++sent;
        scheduleAfter(SimTime(250, SIMTIME_MS), timer);
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        const auto address = packet->getTag<L3AddressInd>();
        const auto source = address->getSrcAddress();
        const auto dest = address->getDestAddress();
        const int port = packet->getTag<L4PortInd>()->getSrcPort();
        if (source.getType() != L3Address::IPv4 || port <= 0 ||
            (responder ? dest != group : (port != 5355 || dest != L3Address(Ipv4Address(par("localAddress").stringValue())))) ||
            packet->getDataLength() != B(responder ? question.size() : answer.size() + 4)) {
            delete packet;
            return;
        }
        const Bytes data = packet->peekDataAsBytes()->getBytes();
        delete packet;
        if (responder) {
            if (!std::equal(question.begin()+2, question.end(), data.begin()+2)) return;
            ++matched;
            Bytes reply = answer;
            reply[0] = data[0];
            reply[1] = data[1];
            auto response = new Packet("LLMNR A answer");
            response->insertAtBack(makeShared<BytesChunk>(reply));
            socket.sendTo(response, source, port);
            ++sent;
            return;
        }
        if (!sent || resolved || timedOut || !std::equal(answer.begin(), answer.end(), data.begin())) return;
        uint32_t ip = 0;
        for (size_t i = answer.size(); i < data.size(); ++i) ip = (ip << 8) | data[i];
        if (source != L3Address(Ipv4Address(ip))) return;
        ++matched;
        resolved = true;
        cancelEvent(timer);
        recordScalar("llmnrLookupSeconds", (simTime() - firstQuery).dbl());
        recordScalar("llmnrResolvedIpv4", double(ip));
        EV_INFO << par("hostLabel").stringValue() << " -> " << source << "\n";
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
        recordScalar(responder ? "llmnrAnswersSent" : "llmnrQueriesSent", sent);
        recordScalar(responder ? "llmnrMatchedQueries" : "llmnrMatchedAnswers", matched);
        if (!responder) {
            recordScalar("llmnrResolved", resolved);
            recordScalar("llmnrTimedOut", timedOut);
        }
        ApplicationBase::finish();
    }
  public:
    ~SimLlmnr() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimLlmnr);
