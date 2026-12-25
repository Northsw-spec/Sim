// SPDX-License-Identifier: LGPL-3.0-or-later
// RFC 7348 static unicast VTEPs with one simulated tenant per endpoint.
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

class SimVxlan final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    UdpSocket listener, tunnel;
    Ipv4Address peer, tenant, target;
    uint32_t vni=0;
    cMessage *probe=nullptr;
    int sent=0, received=0, mismatch=0, invalid=0, requests=0, replies=0;
    bool pending=false;
    Bytes learned;

    static void append(Bytes& b, uint32_t value, int width) {
        for (int i=width-1; i>=0; --i) b.push_back(uint8_t(value>>(8*i)));
    }
    static uint32_t read(const Bytes& b, int offset, int width) {
        uint32_t result=0;
        for (int i=0;i<width;++i) result=(result<<8)|b.at(offset+i);
        return result;
    }
    static Bytes mac(const Ipv4Address& address) {
        Bytes result{0x02,0x56};
        append(result,address.getInt(),4);
        return result;
    }
    void encapsulate(bool reply, const Bytes& destination) {
        Bytes frame{0x08,0,0,0};
        append(frame,vni,3);
        frame.push_back(0);
        const auto source=mac(tenant);
        frame.insert(frame.end(),destination.begin(),destination.end());
        frame.insert(frame.end(),source.begin(),source.end());
        // Ethernet II followed by Ethernet/IPv4 ARP, padded without inner FCS.
        frame.insert(frame.end(),{0x08,0x06,0,1,0x08,0,6,4});
        append(frame,reply ? 2 : 1,2);
        frame.insert(frame.end(),source.begin(),source.end());
        append(frame,tenant.getInt(),4);
        if (reply) frame.insert(frame.end(),destination.begin(),destination.end());
        else frame.insert(frame.end(),6,0);
        append(frame,target.getInt(),4);
        frame.resize(68,0);
        auto packet=new Packet(reply ? "VXLAN-ARP-Reply" : "VXLAN-ARP-Request");
        packet->insertAtBack(makeShared<BytesChunk>(frame));
        tunnel.sendTo(packet,L3Address(peer),4789);
        ++sent;
    }
    void decapsulate(const Bytes& b) {
        ++received;
        if (!(b[0]&8)) { ++invalid; return; }
        if (read(b,4,3)!=vni) { ++mismatch; return; }
        const Bytes destination(b.begin()+8,b.begin()+14);
        const Bytes source(b.begin()+14,b.begin()+20);
        const Bytes arpSource(b.begin()+30,b.begin()+36);
        const Bytes arpTarget(b.begin()+40,b.begin()+46);
        if (read(b,20,2)!=0x0806 || read(b,22,2)!=1 || read(b,24,2)!=0x0800 ||
            b[26]!=6 || b[27]!=4 || source!=arpSource || (source[0]&1) ||
            read(b,36,4)!=target.getInt() || read(b,46,4)!=tenant.getInt()) {
            ++invalid;
            return;
        }
        const auto opcode=read(b,28,2);
        if (opcode==1 && destination==Bytes(6,255)) {
            ++requests;
            encapsulate(true,source);
        } else if (opcode==2 && pending && destination==mac(tenant) && arpTarget==destination) {
            learned=source;
            pending=false;
            ++replies;
            cancelEvent(probe);
        } else ++invalid;
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage==INITSTAGE_LOCAL) probe=new cMessage("vxlan-arp");
    }
    void handleStartOperation(LifecycleOperation *) override {
        peer=Ipv4Address(par("peerAddress").stringValue());
        tenant=Ipv4Address(par("tenantAddress").stringValue());
        target=Ipv4Address(par("targetAddress").stringValue());
        auto id=par("vni").intValue();
        if (id<1 || id>16777215) throw cRuntimeError("Invalid VXLAN VNI");
        vni=id;
        listener.setOutputGate(gate("socketOut"));
        listener.setCallback(this);
        listener.bind(4789);
        tunnel.setOutputGate(gate("socketOut"));
        tunnel.setCallback(this);
        tunnel.bind(49152+(tenant.getInt()%16384));
        learned.clear();
        pending=false;
        if (par("initiate").boolValue()) scheduleAfter(SimTime(1),probe);
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg==probe) {
            pending=true;
            encapsulate(false,Bytes(6,255));
            if (sent<3) scheduleAfter(SimTime(1),probe);
        } else if (listener.belongsToSocket(msg)) listener.processMessage(msg);
        else if (tunnel.belongsToSocket(msg)) tunnel.processMessage(msg);
        else delete msg;
    }
    void socketDataArrived(UdpSocket *socket, Packet *packet) override {
        const auto src=packet->getTag<L3AddressInd>()->getSrcAddress();
        if (socket==&listener && src==L3Address(peer) && packet->getDataLength()==B(68))
            decapsulate(packet->peekDataAsBytes()->getBytes());
        else ++invalid;
        delete packet;
    }
    void socketErrorArrived(UdpSocket *, Indication *indication) override { delete indication; }
    void socketClosed(UdpSocket *) override {}
    void handleStopOperation(LifecycleOperation *) override {
        cancelEvent(probe);
        listener.close();
        tunnel.close();
        delayActiveOperationFinish(par("stopOperationTimeout"));
    }
    void handleCrashOperation(LifecycleOperation *operation) override {
        cancelEvent(probe);
        if (operation->getRootModule()!=getContainingNode(this)) {
            listener.destroy();
            tunnel.destroy();
        }
        listener.setCallback(nullptr);
        tunnel.setCallback(nullptr);
    }
    void finish() override {
        recordScalar("vxlanEncapsulated",sent);
        recordScalar("vxlanReceived",received);
        recordScalar("vxlanVniDrops",mismatch);
        recordScalar("vxlanInvalid",invalid);
        recordScalar("vxlanArpRequestsReceived",requests);
        recordScalar("vxlanArpRepliesReceived",replies);
        recordScalar("vxlanResolved",learned.empty() ? 0 : 1);
        ApplicationBase::finish();
    }
  public:
    ~SimVxlan() override { if (probe) cancelAndDelete(probe); }
};

Define_Module(SimVxlan);
