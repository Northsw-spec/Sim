// SPDX-License-Identifier: LGPL-3.0-or-later
// Bounded control-plane profiles. Frames exclude preamble and FCS.
#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include <omnetpp.h>
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"

using namespace omnetpp;
using inet::Packet;
using inet::BytesChunk;
using Bytes = std::vector<uint8_t>;

namespace {
void put16(Bytes& b, uint16_t n) {
    b.push_back(n >> 8);
    b.push_back(n & 255);
}
void put32(Bytes& b, uint32_t n) {
    put16(b, n >> 16);
    put16(b, n);
}
uint16_t read16(const Bytes& b, size_t i) {
    return (uint16_t(b.at(i)) << 8) | b.at(i+1);
}
uint32_t read32(const Bytes& b, size_t i) {
    return (uint32_t(read16(b,i)) << 16) | read16(b,i+2);
}
uint16_t checksum(const Bytes& b) {
    uint32_t sum = 0;
    for (size_t i=0; i<b.size(); i+=2) sum += read16(b,i);
    while (sum >> 16) sum = (sum & 65535) + (sum >> 16);
    return uint16_t(~sum);
}
void seal(Bytes& b, size_t i) {
    auto value = checksum(b);
    b[i] = value >> 8;
    b[i+1] = value & 255;
}
}

class SimControlPort final : public cSimpleModule {
    enum { LLDP=1, LACP=2, VRRP=3 };
    int protocol=0, systemId=0, portId=0, key=0, priority=0, failure=0;
    uint32_t ip=0, vip=0;
    bool active=false, preempt=false, failed=false, master=false, synced=false;
    int tx=0, rx=0, expired=0, transitions=0, partnerKey=0, peerPort=0, peerSystem=0;
    std::string chassis, port;
    Bytes partner;
    cMessage *tick=nullptr, *expiry=nullptr, *fault=nullptr;
    cOutVector sizes, states;
    simtime_t elected=SIMTIME_ZERO;

    void arm(cMessage *timer, simtime_t delay) {
        if (timer->isScheduled()) cancelEvent(timer);
        scheduleAt(simTime()+delay, timer);
    }
    void transmit(Bytes bytes) {
        if (bytes.size()<60) bytes.resize(60,0);
        for (int i=0; i<gateSize("ethg"); ++i) {
            auto *packet = new Packet(protocol==LLDP ? "LLDP" : protocol==LACP ? "LACPDU" : "VRRPv3");
            packet->insertAtBack(inet::makeShared<BytesChunk>(bytes));
            sizes.record(bytes.size());
            send(packet,"ethg$o",i);
            ++tx;
        }
    }
    Bytes ethernet(uint8_t dst, uint16_t type) const {
        Bytes b{1,0x80,0xc2,0,0,dst,2,0};
        put16(b,systemId);
        put16(b,portId);
        put16(b,type);
        return b;
    }
    void lldp(bool shutdown) {
        auto b = ethernet(14,0x88cc);
        auto identifier = [&](int type, const std::string& id) {
            put16(b,(type<<9) | (id.size()+1));
            b.push_back(7);
            b.insert(b.end(),id.begin(),id.end());
        };
        identifier(1,chassis);
        identifier(2,port);
        put16(b,(3<<9)|2);
        put16(b,shutdown ? 0 : 120);
        put16(b,0);
        transmit(b);
    }
    void learn(const Bytes& b) {
        if (b.size()<28 || read16(b,12)!=0x88cc || b[5]!=14) return;
        size_t pos=14;
        for (int type=1; type<=2; ++type) {
            if (pos+3>b.size()) return;
            int header=read16(b,pos), len=header&511;
            if ((header>>9)!=type || len<2 || len>256 || b[pos+2]!=7) return;
            pos+=2+len;
        }
        if (pos+6>b.size() || read16(b,pos)!=0x602 || read16(b,pos+4)!=0) return;
        ++rx;
        int ttl=read16(b,pos+2);
        if (expiry->isScheduled()) cancelEvent(expiry);
        peerSystem=ttl ? read16(b,8) : 0;
        peerPort=ttl ? read16(b,10) : 0;
        states.record(ttl ? 1 : 0);
        if (ttl) arm(expiry,SimTime(ttl));
    }
    Bytes actor() const {
        Bytes a{0x80,0,2,0,0,0};
        put16(a,systemId);
        put16(a,key);
        put16(a,0x8000);
        put16(a,portId);
        a.push_back((active ? 1 : 0) | 6 | (synced ? 8 : 0) |
                    (synced && (partner[14]&8) ? 48 : 0));
        a.resize(18,0);
        return a;
    }
    void lacp() {
        auto b=ethernet(2,0x8809);
        b.insert(b.end(),{1,1,1,20});
        auto a=actor();
        b.insert(b.end(),a.begin(),a.end());
        b.insert(b.end(),{2,20});
        b.insert(b.end(),partner.begin(),partner.end());
        b.insert(b.end(),{3,16});
        b.resize(124,0);
        transmit(b);
    }
    void negotiate(const Bytes& b) {
        if (failed || b.size()!=124 || read16(b,12)!=0x8809 || read16(b,14)!=257 ||
            read16(b,16)!=276 || read16(b,36)!=532 || read16(b,56)!=784) return;
        ++rx;
        auto local=actor();
        synced=std::equal(local.begin(),local.begin()+14,b.begin()+38);
        partner.assign(b.begin()+18,b.begin()+36);
        peerSystem=read16(partner,6);
        peerPort=read16(partner,12);
        partnerKey=read16(partner,8);
        states.record(synced && (partner[14]&8) ? 1 : 0);
        arm(expiry,SimTime(3));
        if (!active && !tick->isScheduled()) arm(tick,SimTime(1, SIMTIME_MS));
    }
    simtime_t skew() const { return SimTime((256-priority)/256.0); }
    void announce(int value) {
        Bytes b{1,0,0x5e,0,0,0x12,0,0,0x5e,0,1,1,8,0};
        Bytes header{0x45,0xc0,0,32,0,0,0,0,255,112,0,0};
        put32(header,ip);
        put32(header,0xe0000012);
        seal(header,10);
        Bytes ad{0x31,1,uint8_t(value),1,0,100,0,0};
        put32(ad,vip);
        seal(ad,6);
        b.insert(b.end(),header.begin(),header.end());
        b.insert(b.end(),ad.begin(),ad.end());
        transmit(b);
    }
    void elect(const Bytes& b) {
        if (failed || b.size()<46 || read16(b,12)!=0x800 || b[14]!=0x45 ||
            read16(b,16)!=32 || b[22]!=255 || b[23]!=112 || read32(b,30)!=0xe0000012 ||
            read16(b,34)!=0x3101 || b[37]!=1 || read16(b,38)!=100 ||
            read32(b,42)!=vip || checksum(Bytes(b.begin()+14,b.begin()+34)) ||
            checksum(Bytes(b.begin()+34,b.begin()+46))) return;
        ++rx;
        int other=b[36];
        if (master) {
            if (!other) {
                arm(tick,SimTime(1,SIMTIME_MS));
                return;
            }
            if (other<priority || (other==priority && read32(b,26)<=ip)) return;
            master=false;
            states.record(0);
            cancelEvent(tick);
        }
        if (!other) arm(expiry,skew());
        else if (!preempt || other>=priority) arm(expiry,SimTime(3)+skew());
    }
    void onTimeout() {
        if (protocol==VRRP) {
            master=true;
            elected=simTime();
            ++transitions;
            states.record(1);
            announce(priority);
            arm(tick,SimTime(1));
        } else {
            ++expired;
            peerSystem=peerPort=partnerKey=0;
            synced=false;
            partner.assign(18,0);
            states.record(0);
            if (protocol==LACP && !active) cancelEvent(tick);
        }
    }
    void interrupt() {
        if (failure==2 && protocol==LLDP) lldp(true);
        if (failure==2 && master) announce(0);
        failed=true;
        master=synced=false;
        cancelEvent(tick);
        if (protocol==VRRP || failure==3) {
            cancelEvent(expiry);
            peerSystem=peerPort=partnerKey=0;
        }
        states.record(0);
    }
  protected:
    void initialize() override {
        auto number = [&](const char *name, int64_t lo, int64_t hi) {
            int64_t n=par(name).intValue();
            if (n<lo || n>hi) throw cRuntimeError("Invalid control parameter %s",name);
            return n;
        };
        protocol=number("protocol",1,3);
        systemId=number("systemId",1,65535);
        portId=number("portId",1,65535);
        key=number("actorKey",1,65535);
        priority=number("routerPriority",1,254);
        ip=number("routerIp",0,4294967295LL);
        vip=number("virtualIp",0,4294967295LL);
        failure=number("failure",0,3);
        active=par("activeMode").boolValue();
        preempt=par("preempt").boolValue();
        chassis=par("chassisId").stdstringValue();
        port=par("portName").stdstringValue();
        if (gateSize("ethg")<1 || gateSize("ethg")>(protocol==VRRP ? 15 : 1) ||
            (protocol==LLDP && (chassis.empty() || chassis.size()>255 || port.empty() || port.size()>255)) ||
            (protocol==VRRP && (!ip || !vip || ip==vip)))
            throw cRuntimeError("Invalid control-plane endpoint");
        partner.assign(18,0);
        tick=new cMessage("advertise");
        expiry=new cMessage("timeout");
        fault=new cMessage("failure");
        sizes.setName("packetSent:vector(packetBytes)");
        states.setName("controlState");
        states.record(0);
        if (failure==3) { interrupt(); return; }
        if (protocol==VRRP) arm(expiry,SimTime(3)+skew());
        else if (protocol==LLDP || active) arm(tick,SimTime(10,SIMTIME_MS));
        if (failure) arm(fault,SimTime(6));
    }
    void handleMessage(cMessage *msg) override {
        if (msg==fault) interrupt();
        else if (msg==expiry) onTimeout();
        else if (msg==tick) {
            if (protocol==LLDP) lldp(false);
            else if (protocol==LACP) lacp();
            else announce(priority);
            arm(tick,SimTime(protocol==LLDP ? 30 : 1));
        } else {
            std::unique_ptr<Packet> packet(check_and_cast<Packet *>(msg));
            if (failure==3) return;
            Bytes b=packet->peekDataAsBytes()->getBytes();
            if (protocol==LLDP) learn(b);
            else if (protocol==LACP) negotiate(b);
            else elect(b);
        }
    }
    void finish() override {
        recordScalar("controlProtocol",protocol);
        recordScalar("controlTx",tx);
        recordScalar("controlRx",rx);
        recordScalar("controlTimeouts",expired);
        recordScalar("controlPeerSystem",peerSystem);
        recordScalar("controlPeerPort",peerPort);
        recordScalar("controlPartnerKey",partnerKey);
        recordScalar("controlCollecting",synced && (partner[14]&8) ? 1 : 0);
        recordScalar("controlMaster",master ? 1 : 0);
        recordScalar("controlElections",transitions);
        recordScalar("controlLastElection",elected.dbl());
    }
  public:
    ~SimControlPort() override {
        cancelAndDelete(tick);
        cancelAndDelete(expiry);
        cancelAndDelete(fault);
    }
};

Define_Module(SimControlPort);
