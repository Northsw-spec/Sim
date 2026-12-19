// SPDX-License-Identifier: LGPL-3.0-or-later
// Link-local multicast DNS. One uncompressed host.local A question or answer.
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

class SimMdns final : public ApplicationBase, public UdpSocket::ICallback {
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
        qname.insert(qname.end(), {5,'l','o','c','a','l',0});
        question = {0,0,0,0,0,1,0,0,0,0,0,0};
        question.insert(question.end(), qname.begin(), qname.end());
        question.insert(question.end(), {0,1,0,1});
        answer = {0,0,0x84,0,0,0,0,1,0,0,0,0};
        answer.insert(answer.end(), qname.begin(), qname.end());
        // Unique IN A record, cache flush, TTL 120, four address bytes.
        answer.insert(answer.end(), {0,1,0x80,1,0,0,0,120,0,4});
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
            timer = new cMessage("mdns-timer");
            group = L3Address(Ipv4Address("224.0.0.251"));
            responder = par("responder").boolValue();
            buildMessages();
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        auto table = getModuleFromPar<IInterfaceTable>(par("interfaceTableModule"), this);
        auto ie = table->findInterfaceByName(par("interfaceName").stringValue());
        if (!ie) throw cRuntimeError("Missing mDNS Ethernet interface");
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(5353);
        socket.setTimeToLive(255);
        socket.setMulticastOutputInterface(ie->getInterfaceId());
        socket.joinMulticastGroup(group, ie->getInterfaceId());
        if (!responder && !resolved && !timedOut)
            scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) { socket.processMessage(msg); return; }
        if (!responder && sent >= 3) { timedOut = true; return; }
        if (!responder && !sent) firstQuery = simTime();
        auto packet = new Packet(responder ? "mDNS A answer" : "mDNS A question");
        packet->insertAtBack(makeShared<BytesChunk>(responder ? answer : question));
        socket.sendTo(packet, group, 5353);
        ++sent;
        if (!responder) scheduleAfter(1 << (sent - 1), timer);
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        auto address = packet->getTag<L3AddressInd>();
        if (address->getDestAddress() != group ||
            packet->getTag<L4PortInd>()->getSrcPort() != 5353 ||
            packet->getDataLength() != B(responder ? question.size() : answer.size() + 4)) {
            delete packet;
            return;
        }
        const auto source = address->getSrcAddress();
        const Bytes data = packet->peekDataAsBytes()->getBytes();
        delete packet;
        if (responder) {
            if (data != question) return;
            ++matched;
            if (!timer->isScheduled()) scheduleAfter(uniform(0.02, 0.12), timer);
            return;
        }
        if (!sent || resolved || timedOut || !std::equal(answer.begin(), answer.end(), data.begin())) return;
        uint32_t ip = 0;
        for (size_t i = answer.size(); i < data.size(); ++i) ip = (ip << 8) | data[i];
        if (source != L3Address(Ipv4Address(ip))) return;
        ++matched;
        resolved = true;
        cancelEvent(timer);
        recordScalar("mdnsLookupSeconds", (simTime() - firstQuery).dbl());
        recordScalar("mdnsResolvedIpv4", double(ip));
        EV_INFO << par("hostLabel").stringValue() << ".local -> " << source << "\n";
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
        recordScalar(responder ? "mdnsAnswersSent" : "mdnsQueriesSent", sent);
        recordScalar(responder ? "mdnsMatchedQueries" : "mdnsMatchedAnswers", matched);
        if (!responder) {
            recordScalar("mdnsResolved", resolved);
            recordScalar("mdnsTimedOut", timedOut);
        }
        ApplicationBase::finish();
    }
  public:
    ~SimMdns() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimMdns);
