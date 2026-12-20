// SPDX-License-Identifier: LGPL-3.0-or-later
// One RTP v2 PCMU stream, 8 kHz, 20 ms frames.
#include <algorithm>
#include <cmath>
#include <set>
#include <cstdint>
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

class SimRtp final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    UdpSocket socket;
    cMessage *timer = nullptr;
    L3Address destination;
    bool receiver = false;
    int sent = 0, rejected = 0, duplicates = 0, reordered = 0;
    uint32_t ssrc = 0, timestamp = 0, previousStamp = 0;
    uint16_t sequence = 0, anchor = 0;
    int lowest = 0, highest = 0;
    std::set<int> seen;
    simtime_t previousArrival;
    double jitter = 0;
    cOutVector variation{"rtpJitterMs"};

    static void put32(Bytes& data, int offset, uint32_t value) {
        for (int i = 3; i >= 0; --i) {
            data[offset + i] = uint8_t(value);
            value >>= 8;
        }
    }
    static uint32_t get32(const Bytes& data, int offset) {
        uint32_t result = 0;
        for (int i = 0; i < 4; ++i) result = (result << 8) | data[offset + i];
        return result;
    }
    uint32_t randomWord() {
        return (uint32_t(intuniform(0, 65535)) << 16) | uint32_t(intuniform(0, 65535));
    }
    UdpSocket control;
    cMessage *report = nullptr;
    L3Address controlPeer;
    uint32_t reporter = 0, lastSr = 0, initialStamp = 0;
    simtime_t srArrival, mediaStart;
    int reportsSent = 0, reportsReceived = 0, priorExpected = 0, priorReceived = 0;
    cOutVector remoteJitter{"rtcpRemoteJitterMs"}, loss{"rtcpLossPercent"}, rtt{"rtcpRttMs"};

    // Relative NTP time, using the simulation clock at both endpoints.
    uint64_t ntpNow() const {
        return uint64_t(simTime().dbl() * 4294967296.0);
    }
    // One flow per RTP pair. Each export carries its own template.
    bool flowExport = false, netflow = false;
    uint32_t firstMs = 0, lastMs = 0;
    cOutVector netflowCounts{"netflowPacketCount"}, durations{"netflowDurationMs"};
    uint32_t flowPackets = 0, collected = 0, invalidExports = 0;
    std::set<uint32_t> sequences;
    cOutVector deltas{"ipfixPacketDeltaCount"};

    static Bytes flowTemplate() {
        // Template 256: source/destination IPv4, source/destination port,
        // protocolIdentifier and packetDeltaCount. Data Set ends in 3 pad bytes.
        return {0,2,0,32, 1,0,0,6, 0,8,0,4, 0,12,0,4, 0,7,0,2,
                0,11,0,2, 0,4,0,1, 0,2,0,8, 1,0,0,28};
    }
    static Bytes netflowTemplate() {
        // v9 Template FlowSet 0, template 256. IPv4 tuple, IN_PKTS,
        // FIRST_SWITCHED and LAST_SWITCHED. Data FlowSet includes three pad bytes.
        return {0,0,0,40, 1,0,0,8, 0,8,0,4, 0,12,0,4, 0,7,0,2,
                0,11,0,2, 0,4,0,1, 0,2,0,4, 0,22,0,4, 0,21,0,4, 1,0,0,32};
    }
    uint32_t uptimeMs() const {
        return uint32_t(simTime().inUnit(SIMTIME_MS));
    }
    Bytes netflowMessage() const {
        Bytes data{0,9,0,2}; // Two records: one template and one flow.
        data.resize(20);
        put32(data,4,uptimeMs());
        put32(data,8,uint32_t(simTime().inUnit(SIMTIME_S)));
        put32(data,12,reportsSent);
        put32(data,16,par("netflowSourceId").intValue());
        const auto layout = netflowTemplate();
        data.insert(data.end(),layout.begin(),layout.end());
        data.resize(92);
        put32(data,64,controlPeer.toIpv4().getInt());
        put32(data,68,Ipv4Address(par("localAddress").stringValue()).getInt());
        const uint32_t src = par("mediaPeerPort").intValue();
        put32(data,72,(src << 16) | uint32_t(par("localPort").intValue()));
        data[76] = 17;
        put32(data,77,flowPackets);
        put32(data,81,firstMs);
        put32(data,85,lastMs);
        return data;
    }
    void collectNetflow(const Bytes& data) {
        const auto layout = netflowTemplate();
        const uint32_t port = par("localPort").intValue();
        if (receiver || data.size()!=92 || get32(data,0)!=0x00090002 ||
            get32(data,16)!=par("netflowSourceId").intValue() ||
            !std::equal(layout.begin(),layout.end(),data.begin()+20) ||
            get32(data,64)!=Ipv4Address(par("localAddress").stringValue()).getInt() ||
            get32(data,68)!=controlPeer.toIpv4().getInt() ||
            get32(data,72)!=((port << 16) | uint32_t(par("receiverPort").intValue())) ||
            data[76]!=17 || !get32(data,77) ||
            get32(data,85)-get32(data,81)>uint32_t(par("reportSeconds").intValue()*1000) ||
            !sequences.insert(get32(data,12)).second) {
            ++invalidExports;
            return;
        }
        ++reportsReceived;
        collected += get32(data,77);
        netflowCounts.record(get32(data,77));
        durations.record(get32(data,85)-get32(data,81));
    }
    Bytes ipfixMessage() const {
        Bytes data{0,10,0,76};
        data.resize(16);
        put32(data,4,uint32_t(simTime().dbl()));
        put32(data,8,reportsSent);
        put32(data,12,par("observationDomain").intValue());
        const auto layout = flowTemplate();
        data.insert(data.end(),layout.begin(),layout.end());
        data.resize(76);
        put32(data,52,controlPeer.toIpv4().getInt());
        put32(data,56,Ipv4Address(par("localAddress").stringValue()).getInt());
        const uint32_t src = par("mediaPeerPort").intValue();
        put32(data,60,(src << 16) | uint32_t(par("localPort").intValue()));
        data[64] = 17;
        put32(data,69,flowPackets);
        return data;
    }
    void exportFlow() {
        if (!flowPackets) return;
        const auto data = netflow ? netflowMessage() : ipfixMessage();
        auto packet = new Packet(netflow ? "NetFlow v9" : "IPFIX Template and Data");
        packet->insertAtBack(makeShared<BytesChunk>(data));
        control.sendTo(packet,controlPeer,par("peerControlPort").intValue());
        ++reportsSent;
        flowPackets = 0;
    }
    void collectFlow(const Bytes& data) {
        const auto layout = flowTemplate();
        const uint32_t port = par("localPort").intValue();
        if (receiver || data.size()!=76 || get32(data,0)!=0x000a004c ||
            get32(data,12)!=par("observationDomain").intValue() ||
            !std::equal(layout.begin(),layout.end(),data.begin()+16) ||
            get32(data,52)!=Ipv4Address(par("localAddress").stringValue()).getInt() ||
            get32(data,56)!=controlPeer.toIpv4().getInt() ||
            get32(data,60)!=((port << 16) | uint32_t(par("receiverPort").intValue())) ||
            data[64]!=17 || get32(data,65)!=0 || !get32(data,69) ||
            !sequences.insert(get32(data,8)).second) {
            ++invalidExports;
            return;
        }
        ++reportsReceived;
        collected += get32(data,69);
        deltas.record(get32(data,69));
    }
    void sendReport() {
        const uint32_t id = receiver ? reporter : ssrc;
        Bytes data(receiver ? 32 : 28, 0);
        data[0] = receiver ? 0x81 : 0x80;
        data[1] = receiver ? 201 : 200;
        data[3] = data.size()/4 - 1;
        put32(data, 4, id);
        if (receiver) {
            put32(data, 8, ssrc);
            const int expected = highest + 1;
            const int received = int(seen.size()) + duplicates;
            const int interval = expected - priorExpected;
            const int missing = interval - (received - priorReceived);
            put32(data, 12, uint32_t(expected - received) & 0xffffff);
            if (interval > 0 && missing > 0)
                data[12] = uint8_t(std::min(255, missing * 256 / interval));
            priorExpected = expected;
            priorReceived = received;
            put32(data, 16, uint32_t(anchor) + highest);
            put32(data, 20, uint32_t(jitter));
            put32(data, 24, lastSr);
            if (lastSr) put32(data, 28, uint32_t((simTime()-srArrival).dbl()*65536.0));
        }
        else {
            auto now = ntpNow();
            put32(data, 8, uint32_t(now >> 32));
            put32(data, 12, uint32_t(now));
            put32(data, 16, initialStamp + uint32_t((simTime()-mediaStart).dbl()*8000));
            put32(data, 20, sent);
            put32(data, 24, sent * 160);
        }
        // Compound packet with one SDES CNAME chunk.
        const std::string name = par("localAddress").stringValue();
        const size_t base = data.size();
        data.insert(data.end(), {0x81,202,0,0,0,0,0,0,1,uint8_t(name.size())});
        put32(data, base + 4, id);
        data.insert(data.end(), name.begin(), name.end());
        data.push_back(0);
        while (data.size() % 4) data.push_back(0);
        data[base+3] = (data.size()-base)/4 - 1;
        auto packet = new Packet(receiver ? "RTCP RR + SDES" : "RTCP SR + SDES");
        packet->insertAtBack(makeShared<BytesChunk>(data));
        control.sendTo(packet, controlPeer, par("peerControlPort").intValue());
        ++reportsSent;
    }
    void receiveReport(const Bytes& data) {
        const size_t base = receiver ? 28 : 32;
        if (data.size() < base+12 || data.size()%4 || data[0] != (receiver ? 0x80 : 0x81) ||
            data[1] != (receiver ? 200 : 201) || data[2] || data[3]+1 != int(base/4) ||
            data[base] != 0x81 || data[base+1] != 202 || data[base+2] ||
            (data[base+3]+1)*4 != int(data.size()-base) || get32(data,base+4) != get32(data,4) ||
            data[base+8] != 1 || !data[base+9] || base+10+data[base+9] >= data.size() ||
            data[base+10+data[base+9]] != 0) return;
        if (receiver) {
            if (seen.empty() || get32(data,4) != ssrc) return;
            lastSr = get32(data,10);
            srArrival = simTime();
            reportedSenderPackets = get32(data,20);
        }
        else {
            if (!sent || get32(data,8) != ssrc) return;
            loss.record(data[12]*100.0/256);
            remoteJitter.record(get32(data,20)/8.0);
            const auto lsr = get32(data,24);
            if (lsr) {
                uint32_t delay = uint32_t(ntpNow() >> 16) - lsr - get32(data,28);
                if (delay < 0x80000000u) rtt.record(delay*1000.0/65536);
            }
        }
        ++reportsReceived;
    }
    uint32_t reportedSenderPackets = 0;

  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("rtp-frame");
            receiver = par("receiver").boolValue();
            netflow = par("netflowSourceId").intValue() != 0;
            flowExport = netflow || par("observationDomain").intValue() != 0;
            if (par("mediaPeerPort").intValue())
                controlPeer = L3Address(Ipv4Address(par("controlPeer").stringValue()));
            if (par("controlPort").intValue()) {
                report = new cMessage(flowExport ? "flow-export" : "rtcp-report");
                if (receiver && !flowExport) reporter = randomWord();
            }
            if (!receiver) {
                sequence = uint16_t(intuniform(0, 65535));
                timestamp = randomWord();
                ssrc = randomWord();
                destination = L3Address(Ipv4Address(par("receiverAddress").stringValue()));
            }
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(L3Address(Ipv4Address(par("localAddress").stringValue())), par("localPort").intValue());
        if (report) {
            control.setOutputGate(gate("socketOut"));
            control.setCallback(this);
            control.bind(L3Address(Ipv4Address(par("localAddress").stringValue())), par("controlPort").intValue());
        }
        // Stop cancels the report timer but retains stream statistics.
        if (report && (flowExport ? flowPackets != 0 : (receiver ? !seen.empty() : sent != 0)))
            scheduleAfter(par("reportSeconds").intValue(), report);
        if (!receiver && sent < par("packetCount").intValue())
            scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (report && msg == report) {
            if (flowExport) { exportFlow(); return; }
            sendReport();
            scheduleAfter(par("reportSeconds").intValue(), report);
            return;
        }
        if (msg != timer) {
            if (report && control.belongsToSocket(msg)) control.processMessage(msg);
            else socket.processMessage(msg);
            return;
        }
        if (!sent) { initialStamp = timestamp; mediaStart = simTime(); }
        if (report && !flowExport && !report->isScheduled()) scheduleAfter(par("reportSeconds").intValue(), report);
        Bytes data(172, 0xff); // 160 samples of mu-law silence
        data[0] = 0x80;
        data[1] = sent == 0 ? 0x80 : 0;
        data[2] = uint8_t(sequence >> 8);
        data[3] = uint8_t(sequence++);
        put32(data, 4, timestamp);
        put32(data, 8, ssrc);
        timestamp += 160;
        auto packet = new Packet("RTP PCMU");
        packet->insertAtBack(makeShared<BytesChunk>(data));
        socket.sendTo(packet, destination, par("receiverPort").intValue());
        if (++sent < par("packetCount").intValue()) scheduleAfter(SimTime(20, SIMTIME_MS), timer);
    }
    void socketDataArrived(UdpSocket *which, Packet *packet) override {
        if (par("mediaPeerPort").intValue() && (packet->getTag<L3AddressInd>()->getSrcAddress() != controlPeer ||
            packet->getTag<L4PortInd>()->getSrcPort() != par(which == &control ? "peerControlPort" : "mediaPeerPort").intValue())) {
            delete packet;
            return;
        }
        if (which == &control) {
            if (flowExport) {
                if (netflow && packet->getDataLength() == B(92)) collectNetflow(packet->peekDataAsBytes()->getBytes());
                else if (!netflow && packet->getDataLength() == B(76)) collectFlow(packet->peekDataAsBytes()->getBytes());
                else ++invalidExports;
            }
            else if (packet->getDataLength() >= B(40) && packet->getDataLength() <= B(64))
                receiveReport(packet->peekDataAsBytes()->getBytes());
            delete packet;
            return;
        }
        if (!receiver || packet->getDataLength() != B(172)) {
            ++rejected;
            delete packet;
            return;
        }
        const Bytes data = packet->peekDataAsBytes()->getBytes();
        delete packet;
        if (data[0] != 0x80 || (data[1] & 127) || (!seen.empty() && get32(data, 8) != ssrc)) {
            ++rejected;
            return;
        }
        if (flowExport) {
            if (netflow) {
                lastMs = uptimeMs();
                if (!flowPackets) firstMs = lastMs;
            }
            ++flowPackets;
            if (!report->isScheduled()) scheduleAfter(par("reportSeconds").intValue(), report);
        }
        const uint16_t seq = (data[2] << 8) | data[3];
        const uint32_t stamp = get32(data, 4);
        if (seen.empty()) {
            if (report && !flowExport) scheduleAfter(par("reportSeconds").intValue(), report);
            anchor = seq;
            ssrc = get32(data, 8);
        }
        // Sessions are capped below half the sequence space, even across wrap.
        int index = uint16_t(seq - anchor);
        if (index >= 32768) index -= 65536;
        if (!seen.insert(index).second) { ++duplicates; return; }
        if (index < highest) ++reordered;
        lowest = std::min(lowest, index);
        highest = std::max(highest, index);
        if (seen.size() > 1) {
            int64_t delta = uint32_t(stamp - previousStamp);
            if (delta >= 2147483648LL) delta -= 4294967296LL;
            const double deviation = (simTime() - previousArrival).dbl() * 8000 - delta;
            jitter += (std::abs(deviation) - jitter) / 16;
            variation.record(jitter / 8);
        }
        previousArrival = simTime();
        previousStamp = stamp;
    }
    void socketErrorArrived(UdpSocket *, Indication *indication) override { delete indication; }
    void socketClosed(UdpSocket *) override {}
    void handleStopOperation(LifecycleOperation *) override {
        cancelEvent(timer);
        if (report) { cancelEvent(report); control.close(); }
        socket.close();
        delayActiveOperationFinish(par("stopOperationTimeout"));
    }
    void handleCrashOperation(LifecycleOperation *operation) override {
        cancelEvent(timer);
        if (report) {
            cancelEvent(report);
            if (operation->getRootModule() != getContainingNode(this)) control.destroy();
        }
        if (operation->getRootModule() != getContainingNode(this)) socket.destroy();
    }
    void finish() override {
        if (receiver) {
            recordScalar("rtpUniqueReceived", double(seen.size()));
            recordScalar("rtpDuplicates", duplicates);
            recordScalar("rtpReordered", reordered);
            recordScalar("rtpRejected", rejected);
            if (!seen.empty()) recordScalar("rtpSequenceGaps", highest - lowest + 1 - int(seen.size()));
            if (seen.size() > 1) recordScalar("rtpJitterMsFinal", jitter / 8);
        }
        else recordScalar("rtpSent", sent);
        if (flowExport) {
            if (receiver) {
                recordScalar(netflow ? "netflowExportsSent" : "ipfixExportsSent", reportsSent);
                recordScalar(netflow ? "netflowPendingPackets" : "ipfixPendingPackets", flowPackets);
            }
            else {
                recordScalar(netflow ? "netflowRecordsReceived" : "ipfixRecordsReceived", reportsReceived);
                recordScalar(netflow ? "netflowReportedPackets" : "ipfixReportedPackets", collected);
                recordScalar(netflow ? "netflowRejectedExports" : "ipfixRejectedExports", invalidExports);
            }
        }
        else if (report) {
            recordScalar("rtcpReportsSent", reportsSent);
            recordScalar("rtcpReportsReceived", reportsReceived);
            if (receiver && reportsReceived) recordScalar("rtcpSenderPackets", reportedSenderPackets);
        }
        ApplicationBase::finish();
    }
  public:
    ~SimRtp() override { if (report) cancelAndDelete(report); if (timer) cancelAndDelete(timer); }
};

Define_Module(SimRtp);
