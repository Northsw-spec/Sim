// SPDX-License-Identifier: LGPL-3.0-or-later
// IPFIX v10. One measured UDP flow and one template per transport session.
#include <cmath>
#include <algorithm>
#include <array>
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

class SimIpfix final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    UdpSocket socket;
    Ipv4Address peer, localIp;
    cMessage *timer=nullptr;
    bool collector=false, haveTemplate=false;
    uint32_t domain=0, templateDomain=0;
    int probes=0, observed=0, templates=0, records=0, unknown=0, invalid=0;
    uint64_t octets=0, decodedPackets=0, decodedOctets=0;
    // IPv4 addresses, transport ports, protocolIdentifier, packetDeltaCount,
    // octetDeltaCount. The two counters use their full eight-octet widths.
    static Bytes layout() {
        return {0,8,0,4, 0,12,0,4, 0,7,0,2, 0,11,0,2, 0,4,0,1,
                0,2,0,8, 0,1,0,8};
    }
    static void put(Bytes& b, uint64_t value, int width) {
        for (int i=width-1;i>=0;--i) b.push_back(uint8_t(value>>(8*i)));
    }
    static uint64_t readField(const Bytes& b, size_t offset, int width) {
        uint64_t n=0;
        for (int i=0;i<width;++i) n=(n<<8)|b.at(offset+i);
        return n;
    }
    void sendBytes(const char *name, const Bytes& data, int port) {
        auto packet=new Packet(name);
        packet->insertAtBack(makeShared<BytesChunk>(data));
        socket.sendTo(packet,L3Address(peer),port);
    }
    void exportSet(bool isTemplate) {
        Bytes b;
        put(b,10,2);
        put(b,52,2);
        // Fixed Unix epoch plus the simulation clock. Templates do not
        // advance the sequence number, which counts prior data records.
        put(b,1700000000U+uint32_t(simTime().dbl()),4);
        put(b,records,4);
        put(b,domain,4);
        put(b,isTemplate ? 2 : 256,2);
        put(b,36,2);
        if (isTemplate) {
            put(b,256,2);
            put(b,7,2);
            const auto fields=layout();
            b.insert(b.end(),fields.begin(),fields.end());
            ++templates;
        } else {
            put(b,peer.getInt(),4);
            put(b,localIp.getInt(),4);
            put(b,4739,2);
            put(b,50000,2);
            put(b,17,1);
            put(b,observed,8);
            put(b,octets,8);
            put(b,0,3);
            ++records;
        }
        sendBytes(isTemplate ? "IPFIX-Template" : "IPFIX-Data",b,4739);
    }
    void collect(const Bytes& b, const Ipv4Address& destination) {
        if (b.size()!=52 || readField(b,0,2)!=10 || readField(b,2,2)!=52 ||
            readField(b,18,2)!=36 || readField(b,8,4)!=uint32_t(records)) {
            ++invalid;
            return;
        }
        const auto id=readField(b,16,2);
        const auto incoming=readField(b,12,4);
        if (id==2) {
            if (readField(b,20,2)!=256 || readField(b,22,2)!=7 ||
                Bytes(b.begin()+24,b.end())!=layout()) { ++invalid; return; }
            templateDomain=incoming;
            haveTemplate=true;
            ++templates;
            return;
        }
        if (!haveTemplate || incoming!=templateDomain || id!=256) { ++unknown; return; }
        if (readField(b,20,4)!=destination.getInt() || readField(b,24,4)!=peer.getInt() ||
            readField(b,28,2)!=4739 || readField(b,30,2)!=50000 || b[32]!=17 ||
            readField(b,49,3)!=0) { ++invalid; return; }
        decodedPackets+=readField(b,33,8);
        decodedOctets+=readField(b,41,8);
        ++records;
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage==INITSTAGE_LOCAL) timer=new cMessage("ipfix-window");
    }
    void handleStartOperation(LifecycleOperation *) override {
        collector=par("collector").boolValue();
        peer=Ipv4Address(par("peerAddress").stringValue());
        domain=par("domainId").intValue();
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(collector ? 4739 : 50000);
        scheduleAfter(SimTime(collector ? 1 : 5),timer);
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg!=timer) { socket.processMessage(msg); return; }
        if (collector) {
            sendBytes("UDP-measured-flow",Bytes(128,0x42),50000);
            if (++probes<par("probeCount").intValue()) scheduleAfter(SimTime(100,SIMTIME_MS),timer);
        } else if (par("sendTemplate").boolValue() && !templates) {
            exportSet(true);
            scheduleAfter(SimTime(100,SIMTIME_MS),timer);
        } else if (observed) exportSet(false);
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        const auto addresses=packet->getTag<L3AddressInd>();
        const int sport=packet->getTag<L4PortInd>()->getSrcPort();
        if (addresses->getSrcAddress()!=L3Address(peer) ||
            sport!=(collector ? 50000 : 4739) || packet->getDataLength()!=B(collector ? 52 : 128)) {
            ++invalid;
        } else if (collector) {
            collect(packet->peekDataAsBytes()->getBytes(),addresses->getDestAddress().toIpv4());
        } else if (simTime()<SimTime(5)) {
            localIp=addresses->getDestAddress().toIpv4();
            ++observed;
            // UDP + IPv4 headers without options on the bounded direct link.
            octets+=packet->peekDataAsBytes()->getBytes().size()+8+20;
        }
        delete packet;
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
        recordScalar("ipfixTemplates",templates);
        recordScalar("ipfixRecords",records);
        recordScalar("ipfixInvalid",invalid);
        if (collector) {
            recordScalar("ipfixProbesSent",probes);
            recordScalar("ipfixUnknownTemplate",unknown);
            recordScalar("ipfixDecodedPackets",decodedPackets);
            recordScalar("ipfixDecodedOctets",decodedOctets);
        } else {
            recordScalar("ipfixObservedPackets",observed);
            recordScalar("ipfixObservedOctets",octets);
        }
        ApplicationBase::finish();
    }
  public:
    ~SimIpfix() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimIpfix);
