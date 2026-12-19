// SPDX-License-Identifier: LGPL-3.0-or-later
// SNMPv2c read-only system group, two variable bindings per poll.
#include <map>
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

class SimSnmp final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    UdpSocket socket;
    cMessage *timer = nullptr;
    Ipv4Address serverAddress;
    simtime_t started;
    std::map<int, simtime_t> pending;
    int sent = 0, received = 0, served = 0;
    uint32_t lastTicks = 0;
    cOutVector uptime{"snmpSysUpTimeTicks"}, latency{"snmpRoundTripMs"};

    // All supported messages use definite, short-form BER lengths.
    static void append(Bytes& out, const Bytes& part) {
        out.insert(out.end(), part.begin(), part.end());
    }
    static Bytes tlv(uint8_t tag, const Bytes& body) {
        if (body.size() >= 128) throw cRuntimeError("SNMP field exceeds profile");
        Bytes result{tag, uint8_t(body.size())};
        append(result, body);
        return result;
    }
    static Bytes ticksValue(uint32_t ticks) {
        Bytes value;
        do {
            value.insert(value.begin(), uint8_t(ticks));
            ticks >>= 8;
        } while (ticks);
        if (value.front() & 0x80) value.insert(value.begin(), 0);
        return tlv(0x43, value);
    }
    static Bytes binding(uint8_t object, const Bytes& value) {
        Bytes body = tlv(6, {43, 6, 1, 2, 1, 1, object, 0});
        append(body, value);
        return tlv(0x30, body);
    }
    static Bytes message(uint8_t id, bool reply, uint32_t ticks = 0, const std::string& name = "") {
        Bytes vars = binding(3, reply ? ticksValue(ticks) : tlv(5, {}));
        append(vars, binding(5, reply ? tlv(4, Bytes(name.begin(), name.end())) : tlv(5, {})));
        Bytes pdu{2, 1, id, 2, 1, 0, 2, 1, 0};
        append(pdu, tlv(0x30, vars));
        Bytes body{2, 1, 1};
        append(body, tlv(4, {'p','u','b','l','i','c'}));
        append(body, tlv(reply ? 0xa2 : 0xa0, pdu));
        return tlv(0x30, body);
    }

    struct Reader {
        const Bytes& bytes;
        size_t pos = 0;
        bool take(uint8_t tag, Bytes& value) {
            if (bytes.size() - pos < 2 || bytes[pos] != tag) return false;
            size_t length = bytes[pos + 1];
            pos += 2;
            if (length >= 128 || length > bytes.size() - pos) return false;
            value.assign(bytes.begin() + pos, bytes.begin() + pos + length);
            pos += length;
            return true;
        }
    };
    static bool decode(const Bytes& data, bool reply, uint8_t& id, uint32_t& ticks, std::string& name) {
        Bytes body, pdu, field, vars, first, second, value;
        Reader outer{data}, header{body}, fields{pdu}, list{vars}, timeVar{first}, nameVar{second};
        if (!outer.take(0x30, body) || !header.take(2, field) || !header.take(4, field) ||
                !header.take(reply ? 0xa2 : 0xa0, pdu) || !fields.take(2, field) ||
                field.size() != 1 || field[0] == 0 || field[0] > 127) return false;
        id = field[0];
        if (!reply) return data == message(id, false);
        if (!fields.take(2, field) || !fields.take(2, field) || !fields.take(0x30, vars) ||
                !list.take(0x30, first) || !list.take(0x30, second) ||
                !timeVar.take(6, field) || !timeVar.take(0x43, value) ||
                value.empty() || value.size() > 5 || !nameVar.take(6, field) ||
                !nameVar.take(4, field) || field.empty() || field.size() > 48) return false;
        ticks = 0;
        for (auto byte : value) ticks = (ticks << 8) | byte;
        name.assign(field.begin(), field.end());
        // Require the precise version, community, OIDs, status and enclosing lengths.
        return data == message(id, true, ticks, name);
    }
    void sendPacket(const Bytes& bytes, const L3Address& destination, int port) {
        auto packet = new Packet("SNMP-message");
        packet->insertAtBack(makeShared<BytesChunk>(bytes));
        socket.sendTo(packet, destination, port);
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) timer = new cMessage("snmp-poll");
    }
    void handleStartOperation(LifecycleOperation *) override {
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        const bool server = par("server").boolValue();
        socket.bind(server ? 161 : -1);
        started = simTime();
        pending.clear();
        if (!server && sent < par("samples").intValue()) {
            serverAddress = Ipv4Address(par("serverAddress").stringValue());
            const simtime_t start = par("startTime");
            scheduleAt(std::max(start, simTime()), timer);
        }
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) { socket.processMessage(msg); return; }
        ++sent;
        pending.emplace(sent, simTime());
        sendPacket(message(uint8_t(sent), false), L3Address(serverAddress), 161);
        if (sent < par("samples").intValue()) scheduleAfter(par("intervalSeconds").intValue(), timer);
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        const auto source = packet->getTag<L3AddressInd>()->getSrcAddress();
        const int port = packet->getTag<L4PortInd>()->getSrcPort();
        if (source.getType() != L3Address::IPv4 || port < 1 ||
                packet->getDataLength() < B(1) || packet->getDataLength() > B(129)) {
            delete packet;
            return;
        }
        const Bytes data = packet->peekDataAsBytes()->getBytes();
        delete packet;
        const bool agent = par("server").boolValue();
        if (!agent && (port != 161 || source.toIpv4() != serverAddress)) return;
        uint8_t id = 0;
        uint32_t ticks = 0;
        std::string name;
        if (!decode(data, !agent, id, ticks, name)) return;
        if (agent) {
            ticks = uint32_t((simTime() - started).inUnit(SIMTIME_MS) / 10);
            sendPacket(message(id, true, ticks, par("systemName").stringValue()), source, port);
            ++served;
            return;
        }
        auto it = pending.find(id);
        if (it == pending.end()) return;
        latency.record((simTime() - it->second).dbl() * 1000);
        pending.erase(it);
        ++received;
        lastTicks = ticks;
        uptime.record(ticks);
        EV_INFO << "SNMP sysName.0=" << name << " sysUpTime.0=" << ticks << " ticks\n";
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
        if (par("server").boolValue()) recordScalar("snmpResponsesSent", served);
        else {
            recordScalar("snmpGetRequests", sent);
            recordScalar("snmpResponsesReceived", received);
            recordScalar("snmpUnanswered", sent - received);
            if (received) recordScalar("snmpLastSysUpTimeTicks", lastTicks);
        }
        ApplicationBase::finish();
    }
  public:
    ~SimSnmp() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimSnmp);
