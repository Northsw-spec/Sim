// SPDX-License-Identifier: LGPL-3.0-or-later
// Single-hop asynchronous BFD v1 over INET IPv4/UDP (RFC 5880/5881).
#include <cmath>
#include <algorithm>
#include "inet/networklayer/common/HopLimitTag_m.h"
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

class SimBfd final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    enum Session { Down=1, Init=2, Up=3 };
    Session local=Down;
    UdpSocket receiver, sender;
    Ipv4Address peer;
    cMessage *periodic=nullptr, *deadline=nullptr, *silence=nullptr;
    uint32_t discriminator=0, remote=0, interval=0, remoteMinRx=0;
    int multiplier=0, diagnostic=0;
    bool silent=false;
    int sent=0, received=0, rejected=0, ups=0, timeouts=0;
    simtime_t established=SIMTIME_ZERO, lastLoss=SIMTIME_ZERO;
    cOutVector changes;

    static void put(Bytes& b, int offset, uint32_t n) {
        for (int i=3;i>=0;--i) { b[offset+i]=n & 255; n>>=8; }
    }
    static uint32_t get(const Bytes& b, int offset) {
        uint32_t n=0;
        for (int i=0;i<4;++i) n=(n<<8)|b[offset+i];
        return n;
    }
    uint32_t desired() const { return local==Up ? interval : 1000000U; }
    void transition(Session next) {
        if (next==local) return;
        local=next;
        changes.record(int(local));
        if (next==Up) { established=simTime(); ++ups; diagnostic=0; }
    }
    void transmit() {
        if (silent) return;
        Bytes b(24,0);
        b[0]=0x20 | diagnostic;
        b[1]=int(local)<<6;
        b[2]=multiplier;
        b[3]=24;
        put(b,4,discriminator);
        put(b,8,remote);
        put(b,12,desired());
        put(b,16,interval);
        auto packet=new Packet("BFD-Control");
        packet->insertAtBack(makeShared<BytesChunk>(b));
        sender.sendTo(packet,L3Address(peer),3784);
        ++sent;
        // Jitter is sampled by the seeded OMNeT++ RNG.
        const double seconds=std::max(desired(),remoteMinRx)*1e-6;
        scheduleAfter(SimTime(seconds*uniform(0.75,1.0)),periodic);
    }
    void resignal() {
        cancelEvent(periodic);
        transmit();
    }
    void cancelTimers() {
        cancelEvent(periodic);
        cancelEvent(deadline);
        cancelEvent(silence);
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage!=INITSTAGE_LOCAL) return;
        periodic=new cMessage("bfd-transmit");
        deadline=new cMessage("bfd-detection");
        silence=new cMessage("bfd-silence");
        changes.setName("bfdState");
    }
    void handleStartOperation(LifecycleOperation *) override {
        peer=Ipv4Address(par("peerAddress").stringValue());
        auto ms=par("intervalMs").intValue();
        auto mult=par("detectMultiplier").intValue();
        auto id=par("discriminator").intValue();
        auto stop=par("silenceAt").intValue();
        if (ms<50 || ms>1000 || mult<3 || mult>10 || id<1 || id>65535 || stop<0 || stop>300)
            throw cRuntimeError("Invalid BFD parameters");
        interval=ms*1000;
        multiplier=mult;
        discriminator=id;
        receiver.setOutputGate(gate("socketOut"));
        receiver.setCallback(this);
        receiver.bind(3784);
        sender.setOutputGate(gate("socketOut"));
        sender.setCallback(this);
        sender.bind(49152);
        sender.setTimeToLive(255);
        silent=false;
        local=Down;
        remote=remoteMinRx=0;
        diagnostic=0;
        changes.record(int(local));
        scheduleAfter(SimTime(1),periodic);
        if (stop) scheduleAfter(SimTime(stop),silence);
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg==periodic) transmit();
        else if (msg==silence) {
            silent=true;
            cancelEvent(periodic);
        }
        else if (msg==deadline) {
            ++timeouts;
            lastLoss=simTime();
            diagnostic=1;
            remote=remoteMinRx=0;
            transition(Down);
            resignal();
        }
        else if (receiver.belongsToSocket(msg)) receiver.processMessage(msg);
        else if (sender.belongsToSocket(msg)) sender.processMessage(msg);
        else delete msg;
    }
    void socketDataArrived(UdpSocket *socket, Packet *packet) override {
        const auto src=packet->getTag<L3AddressInd>()->getSrcAddress();
        const int sport=packet->getTag<L4PortInd>()->getSrcPort();
        const auto ttl=packet->findTag<HopLimitInd>();
        if (socket!=&receiver || src!=L3Address(peer) || sport<49152 ||
            !ttl || ttl->getHopLimit()!=255 || packet->getDataLength()!=B(24)) {
            ++rejected;
            delete packet;
            return;
        }
        Bytes b=packet->peekDataAsBytes()->getBytes();
        delete packet;
        const int state=b[1]>>6;
        const auto my=get(b,4), your=get(b,8), tx=get(b,12), rx=get(b,16);
        // No auth, echo, demand mode or dynamic parameter changes in this profile.
        if ((b[0]>>5)!=1 || (b[1]&0x3f) || !b[2] || b[3]!=24 || !my ||
            (your && your!=discriminator) || (!your && state>Down) ||
            !tx || !rx || get(b,20)!=0 || (remote && remote!=my && state>Down)) {
            ++rejected;
            return;
        }
        ++received;
        remote=my;
        remoteMinRx=rx;
        auto before=local;
        if (state==0 || (local==Up && state==Down)) {
            diagnostic=3;
            transition(Down);
        }
        else if (local==Down && state==Down) transition(Init);
        else if ((local==Down && state==Init) || (local==Init && state>=Init))
            transition(Up);
        cancelEvent(deadline);
        if (local!=Down)
            scheduleAfter(SimTime(int64_t(b[2])*std::max(interval,tx),SIMTIME_US),deadline);
        if (before!=local) resignal();
    }
    void socketErrorArrived(UdpSocket *, Indication *indication) override { delete indication; }
    void socketClosed(UdpSocket *) override {}
    void handleStopOperation(LifecycleOperation *) override {
        cancelTimers();
        receiver.close();
        sender.close();
        delayActiveOperationFinish(par("stopOperationTimeout"));
    }
    void handleCrashOperation(LifecycleOperation *operation) override {
        cancelTimers();
        if (operation->getRootModule()!=getContainingNode(this)) {
            receiver.destroy();
            sender.destroy();
        }
        receiver.setCallback(nullptr);
        sender.setCallback(nullptr);
    }
    void finish() override {
        recordScalar("bfdSent",sent);
        recordScalar("bfdReceived",received);
        recordScalar("bfdRejected",rejected);
        recordScalar("bfdUpTransitions",ups);
        recordScalar("bfdTimeouts",timeouts);
        recordScalar("bfdFinalState",int(local));
        if (ups) recordScalar("bfdLastUpSeconds",established.dbl());
        if (timeouts) recordScalar("bfdLastDetectionSeconds",lastLoss.dbl());
        ApplicationBase::finish();
    }
  public:
    ~SimBfd() override {
        if (periodic) cancelAndDelete(periodic);
        if (deadline) cancelAndDelete(deadline);
        if (silence) cancelAndDelete(silence);
    }
};

Define_Module(SimBfd);
