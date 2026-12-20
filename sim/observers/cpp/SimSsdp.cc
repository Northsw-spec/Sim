// SPDX-License-Identifier: LGPL-3.0-or-later
// SSDP root-device and UUID discovery over simulated IPv4 UDP.
#include <set>
#include <map>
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

class SimSsdp final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    UdpSocket socket;
    L3Address group;
    cMessage *timer = nullptr;
    bool responder = false, started = false, finished = false;
    int sent = 0, matched = 0;
    simtime_t firstQuery;
    std::set<std::string> devices;
    struct Reply { L3Address peer; int port; std::string target; };
    std::map<cMessage *, Reply> pending;

    static std::string header(const std::string& msg, const std::string& name) {
        const auto key = "\r\n" + name + ": ";
        auto pos = msg.find(key);
        if (pos == std::string::npos) return {};
        pos += key.size();
        auto end = msg.find("\r\n", pos);
        if (end == std::string::npos || msg.find(key, end) != std::string::npos) return {};
        return msg.substr(pos, end-pos);
    }
    void transmit(const std::string& text, const L3Address& peer, int port) {
        auto packet = new Packet(responder ? "SSDP 200 OK" : "SSDP M-SEARCH");
        packet->insertAtBack(makeShared<BytesChunk>(Bytes(text.begin(), text.end())));
        socket.sendTo(packet, peer, port);
        ++sent;
    }
    void clearReplies() {
        for (auto& item : pending) cancelAndDelete(item.first);
        pending.clear();
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("ssdp-timer");
            group = L3Address(Ipv4Address("239.255.255.250"));
            responder = par("responder").boolValue();
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        auto table = getModuleFromPar<IInterfaceTable>(par("interfaceTableModule"), this);
        auto ie = table->findInterfaceByName(par("interfaceName").stringValue());
        if (!ie) throw cRuntimeError("Missing SSDP Ethernet interface");
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(responder ? 1900 : -1);
        socket.setTimeToLive(2);
        socket.setMulticastOutputInterface(ie->getInterfaceId());
        if (responder) socket.joinMulticastGroup(group, ie->getInterfaceId());
        if (!responder && !finished) {
            started = false;
            scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
        }
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg == timer) {
            if (started) { finished = true; return; }
            started = true;
            firstQuery = simTime();
            const int mx = par("mxSeconds").intValue();
            transmit("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: " +
                     std::to_string(mx) + "\r\nST: " + par("target").stringValue() + "\r\n\r\n", group, 1900);
            scheduleAfter(mx, timer);
            return;
        }
        if (!msg->isSelfMessage()) { socket.processMessage(msg); return; }
        const Reply reply = pending.at(msg);
        pending.erase(msg);
        delete msg;
        std::string usn = par("target").stringValue();
        if (reply.target == "upnp:rootdevice") usn += "::upnp:rootdevice";
        transmit(std::string("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: http://") +
                 par("localAddress").stringValue() + ":" + std::to_string(par("descriptionPort").intValue()) +
                 "/device.xml\r\nSERVER: Sim/1.0 UPnP/1.0 Sim/1.0\r\nST: " + reply.target +
                 "\r\nUSN: " + usn + "\r\n\r\n", reply.peer, reply.port);
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        const auto addr = packet->getTag<L3AddressInd>();
        const auto source = addr->getSrcAddress();
        const int port = packet->getTag<L4PortInd>()->getSrcPort();
        if (port <= 0 || source.getType() != L3Address::IPv4 ||
            addr->getDestAddress() != (responder ? group : L3Address(Ipv4Address(par("localAddress").stringValue()))) ||
            packet->getDataLength() < B(4) || packet->getDataLength() > B(1500)) {
            delete packet;
            return;
        }
        const Bytes bytes = packet->peekDataAsBytes()->getBytes();
        delete packet;
        const std::string msg(bytes.begin(),bytes.end());
        if (msg.find("\r\n\r\n") != msg.size()-4) return;
        const auto target = header(msg,"ST");
        if (responder) {
            const auto mx = header(msg,"MX");
            if (msg.find("M-SEARCH * HTTP/1.1\r\n") != 0 || header(msg,"HOST") != "239.255.255.250:1900" ||
                header(msg,"MAN") != "\"ssdp:discover\"" || mx.size()!=1 || mx[0]<'1' || mx[0]>'5' ||
                (target != "upnp:rootdevice" && target != par("target").stringValue())) return;
            ++matched;
            auto event = new cMessage("ssdp-delayed-reply");
            pending.emplace(event, Reply{source, port, target});
            scheduleAfter(uniform(0, mx[0]-'0'), event);
            return;
        }
        if (!started || finished || port != 1900 || msg.find("HTTP/1.1 200 OK\r\n") != 0 ||
            target != par("target").stringValue()) return;
        auto usn = header(msg,"USN");
        const auto location = header(msg,"LOCATION");
        if (location.find("http://" + source.str() + ":") != 0 || usn.find("uuid:") != 0) return;
        if (target == "upnp:rootdevice") {
            if (usn.size()<41 || usn.substr(41)!="::upnp:rootdevice") return;
            usn.resize(41);
        }
        else if (usn != target) return;
        ++matched;
        if (!devices.insert(usn).second) return;
        if (devices.size()==1) recordScalar("ssdpFirstReplySeconds", (simTime()-firstQuery).dbl());
        EV_INFO << "SSDP " << usn << " " << location << "\n";
    }
    void socketErrorArrived(UdpSocket *, Indication *indication) override { delete indication; }
    void socketClosed(UdpSocket *) override {}
    void handleStopOperation(LifecycleOperation *) override {
        clearReplies();
        cancelEvent(timer);
        socket.close();
        delayActiveOperationFinish(par("stopOperationTimeout"));
    }
    void handleCrashOperation(LifecycleOperation *operation) override {
        clearReplies();
        cancelEvent(timer);
        if (operation->getRootModule() != getContainingNode(this)) socket.destroy();
    }
    void finish() override {
        recordScalar(responder ? "ssdpAnswersSent" : "ssdpQueriesSent", sent);
        recordScalar(responder ? "ssdpMatchedQueries" : "ssdpMatchedAnswers", matched);
        if (!responder) {
            recordScalar("ssdpUniqueDevices", double(devices.size()));
            recordScalar("ssdpTimedOut", finished && devices.empty());
        }
        ApplicationBase::finish();
    }
  public:
    ~SimSsdp() override { clearReplies(); if (timer) cancelAndDelete(timer); }
};

Define_Module(SimSsdp);
