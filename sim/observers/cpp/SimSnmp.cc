// SPDX-License-Identifier: LGPL-3.0-or-later
// SNMPv2c GET of sysName.0 and one unknown-object control over UDP.
#include <algorithm>
#include <cstdint>
#include <map>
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
    std::map<int, bool> pending;
    int sent = 0, served = 0, names = 0, missing = 0, lastLength = 0;
    static constexpr const char *sysName = "1.3.6.1.2.1.1.5.0";

    static void append(Bytes& out, const Bytes& part) {
        out.insert(out.end(), part.begin(), part.end());
    }
    static Bytes tlv(uint8_t tag, const Bytes& value) {
        if (value.size() >= 128) throw cRuntimeError("SNMP field exceeds bounded profile");
        Bytes result{tag, uint8_t(value.size())};
        append(result, value);
        return result;
    }
    static Bytes message(int id, bool reply, bool known, const std::string& name = "") {
        Bytes oid{43, 6, 1, 2, 1, 1, uint8_t(known ? 5 : 99), 0};
        Bytes binding = tlv(6, oid);
        append(binding, !reply ? tlv(5, {}) :
               known ? tlv(4, Bytes(name.begin(), name.end())) : tlv(0x80, {}));
        Bytes pdu{2, 1, uint8_t(id), 2, 1, 0, 2, 1, 0};
        append(pdu, tlv(0x30, tlv(0x30, binding)));
        Bytes body{2, 1, 1};
        append(body, tlv(4, {'p','u','b','l','i','c'}));
        append(body, tlv(reply ? 0xa2 : 0xa0, pdu));
        return tlv(0x30, body);
    }

    struct Reader {
        const Bytes& bytes;
        size_t pos = 0;
        bool take(uint8_t tag, Bytes& value) {
            if (pos > bytes.size() || bytes.size() - pos < 2 || bytes[pos] != tag) return false;
            const size_t length = bytes[pos + 1];
            pos += 2;
            if (length >= 128 || length > bytes.size() - pos) return false;
            value.assign(bytes.begin() + pos, bytes.begin() + pos + length);
            pos += length;
            return true;
        }
    };
    static bool decode(const Bytes& data, bool reply, int& id, bool& known, std::string& name) {
        Bytes body, pdu, field, vars, binding, oid, value;
        Reader outer{data}, header{body}, fields{pdu}, list{vars}, var{binding};
        if (!outer.take(0x30, body) || !header.take(2, field) || !header.take(4, field) ||
                !header.take(reply ? 0xa2 : 0xa0, pdu) || !fields.take(2, field) ||
                field.size() != 1 || field[0] == 0 || field[0] > 100) return false;
        id = field[0];
        if (!fields.take(2, field) || !fields.take(2, field) || !fields.take(0x30, vars) ||
                !list.take(0x30, binding) || !var.take(6, oid)) return false;
        if (oid == Bytes({43, 6, 1, 2, 1, 1, 5, 0})) known = true;
        else if (oid == Bytes({43, 6, 1, 2, 1, 1, 99, 0})) known = false;
        else return false;
        if (reply && known) {
            if (!var.take(4, value) || value.empty() || value.size() > 48 ||
                    !std::all_of(value.begin(), value.end(), [](uint8_t c) {
                        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                               (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
                    })) return false;
            name.assign(value.begin(), value.end());
        }
        // Re-encoding checks version, community, status, value tag and all lengths.
        return data == message(id, reply, known, name);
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
        pending.clear();
        if (!server && sent < par("samples").intValue()) {
            serverAddress = Ipv4Address(par("serverAddress").stringValue());
            scheduleAt(std::max(simtime_t(par("startTime")), simTime()), timer);
        }
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) { socket.processMessage(msg); return; }
        const bool known = std::string(par("objectId").stringValue()) == sysName;
        ++sent;
        pending.emplace(sent, known);
        sendPacket(message(sent, false, known), L3Address(serverAddress), 161);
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
        const bool server = par("server").boolValue();
        if (!server && (port != 161 || source.toIpv4() != serverAddress)) return;
        int id = 0;
        bool known = false;
        std::string name;
        if (!decode(data, !server, id, known, name)) return;
        if (server) {
            sendPacket(message(id, true, known, known ? par("systemName").stringValue() : ""), source, port);
            ++served;
            return;
        }
        const auto it = pending.find(id);
        if (it == pending.end() || it->second != known) return;
        pending.erase(it);
        if (known) { ++names; lastLength = name.size(); }
        else ++missing;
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
            recordScalar("snmpNamesReceived", names);
            recordScalar("snmpNoSuchObjects", missing);
            recordScalar("snmpUnanswered", pending.size());
            if (names) recordScalar("snmpLastNameLength", lastLength);
        }
        ApplicationBase::finish();
    }
  public:
    ~SimSnmp() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimSnmp);
