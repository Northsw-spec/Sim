// SPDX-License-Identifier: LGPL-3.0-or-later
// One directly connected DHCPv6 IA_NA server/client. Lease management is opt-in.
// INET performs IPv6 forwarding, UDP, neighbour discovery and DAD.
#include <arpa/inet.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <map>
#include <string>
#include <vector>
#include "inet/applications/base/ApplicationBase.h"
#include "inet/common/ModuleAccess.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/networklayer/common/L3AddressTag_m.h"
#include "inet/networklayer/common/NetworkInterface.h"
#include "inet/networklayer/contract/IInterfaceTable.h"
#include "inet/networklayer/icmpv6/Ipv6NeighbourDiscovery.h"
#include "inet/networklayer/ipv6/Ipv6InterfaceData.h"
#include "inet/transportlayer/common/L4PortTag_m.h"
#include "inet/transportlayer/contract/udp/UdpSocket.h"

using namespace inet;
using namespace omnetpp;

class SimIpv6NeighbourDiscovery : public Ipv6NeighbourDiscovery {
  public:
    void startLeaseDad(const Ipv6Address& address, NetworkInterface *interface) {
        initiateDad(address, interface);
    }
};
Define_Module(SimIpv6NeighbourDiscovery);

class SimDhcpv6IaNa final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    using Options = std::map<unsigned, Bytes>;
    enum class State { Idle, Soliciting, Requesting, Dad, Bound, Renewing, Rebinding, Expired, Failed };
    UdpSocket socket;
    cMessage *timer = nullptr;
    NetworkInterface *ie = nullptr;
    Bytes duid, serverDuid, offered, clientDuid;
    Ipv6Address lease;
    State state = State::Idle;
    uint32_t xid = 0, clientIaid = 0;
    int solicits = 0, adverts = 0, requests = 0, replies = 0, bound = 0;
    int renews = 0, rebinds = 0, renewReceived = 0, rebindReceived = 0, updates = 0, expired = 0;
    simtime_t renewAt, rebindAt, expireAt, serverValidUntil;
    bool leaseCommitted = false;

    static unsigned word(const Bytes& b, size_t p) {
        return (unsigned(b.at(p)) << 8) | b.at(p + 1);
    }
    static void put32(Bytes& b, uint32_t n) {
        for (int shift = 24; shift >= 0; shift -= 8) b.push_back(uint8_t(n >> shift));
    }
    static uint32_t get32(const Bytes& b, size_t p) {
        return (uint32_t(b.at(p)) << 24) | (uint32_t(b.at(p+1)) << 16)
             | (uint32_t(b.at(p+2)) << 8) | b.at(p+3);
    }
    static void option(Bytes& b, unsigned code, const Bytes& value) {
        b.push_back(code >> 8); b.push_back(code);
        b.push_back(value.size() >> 8); b.push_back(value.size());
        b.insert(b.end(), value.begin(), value.end());
    }
    static bool options(const Bytes& b, size_t p, Options& out) {
        if (p > b.size()) return false;
        while (p < b.size()) {
            if (b.size() - p < 4) return false;
            unsigned code = word(b, p), size = word(b, p+2);
            p += 4;
            if (size > b.size() - p || out.count(code)) return false;
            out[code] = Bytes(b.begin()+p, b.begin()+p+size);
            p += size;
        }
        return true;
    }
    static Bytes header(uint8_t type, uint32_t transaction) {
        return {type, uint8_t(transaction >> 16), uint8_t(transaction >> 8), uint8_t(transaction)};
    }
    static Bytes addressBytes(const char *text) {
        Bytes b(16);
        if (inet_pton(AF_INET6, text, b.data()) != 1) throw cRuntimeError("Invalid IA_NA address");
        return b;
    }
    static Ipv6Address addressFrom(const Bytes& bytes) {
        char buf[INET6_ADDRSTRLEN];
        if (bytes.size() != 16 || !inet_ntop(AF_INET6, bytes.data(), buf, sizeof(buf)))
            throw cRuntimeError("Invalid IAADDR");
        return Ipv6Address(buf);
    }
    Bytes ia(uint32_t id, const Bytes& address, bool lifetimes) const {
        Bytes b;
        put32(b, id);
        put32(b, lifetimes ? par("t1").intValue() : 0);
        put32(b, lifetimes ? par("t2").intValue() : 0);
        if (!address.empty()) {
            Bytes a = address;
            put32(a, lifetimes ? par("preferredLifetime").intValue() : 0);
            put32(a, lifetimes ? par("validLifetime").intValue() : 0);
            option(b, 5, a);
        }
        return b;
    }
    static bool parseIa(const Bytes& b, uint32_t& id, uint32_t& t1, uint32_t& t2,
                        Bytes& address, uint32_t& preferred, uint32_t& valid) {
        if (b.size() < 12) return false;
        id = get32(b,0); t1 = get32(b,4); t2 = get32(b,8);
        Options nested;
        if (!options(b, 12, nested) || nested.size() > 1) return false;
        if (nested.empty()) { address.clear(); preferred = valid = 0; return true; }
        if (!nested.count(5) || nested[5].size() != 24) return false;
        auto& a = nested[5];
        address.assign(a.begin(), a.begin()+16);
        preferred = get32(a,16); valid = get32(a,20);
        return preferred <= valid;
    }
    void sendBytes(const Bytes& bytes, const L3Address& dest, int port) {
        auto packet = new Packet("DHCPv6-IA_NA");
        packet->insertAtBack(makeShared<BytesChunk>(bytes));
        // Keep the DHCPv6 exchange on the link-local address after IA_NA is assigned.
        // INET otherwise selects the newly assigned global address for multicast.
        if (!par("server").boolValue()) {
            const auto *ipv6 = ie->getProtocolData<Ipv6InterfaceData>();
            packet->addTag<L3AddressReq>()->setSrcAddress(L3Address(ipv6->getLinkLocalAddress()));
        }
        socket.sendTo(packet, dest, port);
    }
    void sendClient(bool request) {
        const auto *ipv6 = ie->getProtocolData<Ipv6InterfaceData>();
        auto local = ipv6->getLinkLocalAddress();
        if (local.isUnspecified() || ipv6->isTentativeAddress(local)) {
            state = State::Idle;
            scheduleAfter(1, timer);
            return;
        }
        xid = (solicits ? xid + 1 : uint32_t(getId())) & 0xffffff;
        Bytes msg = header(request ? 3 : 1, xid);
        option(msg, 1, duid);
        if (request) option(msg, 2, serverDuid);
        Bytes requested;
        if (request) {
            uint32_t id, t1, t2, preferred, valid;
            if (!parseIa(offered, id, t1, t2, requested, preferred, valid))
                throw cRuntimeError("Invalid stored IA_NA offer");
        }
        option(msg, 3, ia(par("iaid").intValue(), requested, false));
        sendBytes(msg, L3Address(Ipv6Address("ff02::1:2")), 547);
        if (request) { ++requests; state = State::Requesting; }
        else { ++solicits; state = State::Soliciting; }
    }
    void setLeaseTimers(uint32_t t1, uint32_t t2, uint32_t valid) {
        renewAt = simTime() + t1;
        rebindAt = simTime() + t2;
        expireAt = simTime() + valid;
    }
    void sendLeaseMessage(bool rebind) {
        xid = (xid + 1) & 0xffffff;
        Bytes msg = header(rebind ? 6 : 5, xid);
        option(msg, 1, duid);
        if (!rebind) option(msg, 2, serverDuid);
        auto address = addressBytes(lease.str().c_str());
        option(msg, 3, ia(par("iaid").intValue(), address, false));
        state = rebind ? State::Rebinding : State::Renewing;
        if (rebind) ++rebinds; else ++renews;
        sendBytes(msg, L3Address(Ipv6Address("ff02::1:2")), 547);
        scheduleAt(rebind ? expireAt : rebindAt, timer);
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) timer = new cMessage("ia-na-state");
    }
    void handleStartOperation(LifecycleOperation *) override {
        auto table = getModuleFromPar<IInterfaceTable>(par("interfaceTableModule"), this);
        ie = table->findInterfaceByName("eth0");
        if (!ie) throw cRuntimeError("IA_NA requires eth0");
        uint64_t mac = ie->getMacAddress().getInt();
        duid = {0, 3, 0, 1};
        for (int shift = 40; shift >= 0; shift -= 8) duid.push_back(uint8_t(mac >> shift));
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(par("server").boolValue() ? 547 : 546);
        socket.setTimeToLive(1);
        if (par("server").boolValue())
            socket.joinMulticastGroup(L3Address(Ipv6Address("ff02::1:2")), ie->getInterfaceId());
        else {
            socket.setMulticastOutputInterface(ie->getInterfaceId());
            // An interrupted exchange needs a fresh Solicit. Keep a lease only
            // when the interface still owns it after the node restart.
            if (state == State::Dad || state == State::Bound ||
                state == State::Renewing || state == State::Rebinding) {
                if (ie->getProtocolData<Ipv6InterfaceData>()->hasAddress(lease)) {
                    scheduleAt(simTime(), timer);
                    return;
                }
            }
            state = State::Idle;
            scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
        }
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) { socket.processMessage(msg); return; }
        if (state == State::Idle) { sendClient(false); return; }
        // A restart or slow DAD can span several lease deadlines.
        if (simTime() >= expireAt) {
            auto data = ie->getProtocolDataForUpdate<Ipv6InterfaceData>();
            if (data->hasAddress(lease)) data->removeAddress(lease);
            state = State::Expired;
            ++expired;
            return;
        }
        if (state == State::Dad) {
            const auto *data = ie->getProtocolData<Ipv6InterfaceData>();
            if (!data->hasAddress(lease)) { state = State::Failed; return; }
            if (data->isTentativeAddress(lease)) {
                scheduleAt(std::min(expireAt, simTime() + SimTime(1, SIMTIME_S)), timer);
                return;
            }
            state = State::Bound;
            ++bound;
        }
        if (!par("manageLease").boolValue()) return;
        if (simTime() < renewAt) {
            scheduleAt(renewAt, timer);
            return;
        }
        const auto *ipv6 = ie->getProtocolData<Ipv6InterfaceData>();
        auto local = ipv6->getLinkLocalAddress();
        if (local.isUnspecified() || ipv6->isTentativeAddress(local)) {
            scheduleAt(std::min(expireAt, simTime() + SimTime(1, SIMTIME_S)), timer);
            return;
        }
        sendLeaseMessage(simTime() >= rebindAt);
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        auto src = packet->getTag<L3AddressInd>()->getSrcAddress();
        int port = packet->getTag<L4PortInd>()->getSrcPort();
        Bytes b = packet->peekDataAsBytes()->getBytes();
        delete packet;
        if (src.getType() != L3Address::IPv6 || !src.isLinkLocal() || b.size() < 4) return;
        Options opts;
        if (!options(b, 4, opts) || !opts.count(1) || opts[1].size() != 10 ||
            opts[1][0] != 0 || opts[1][1] != 3 || opts[1][2] != 0 || opts[1][3] != 1 ||
            !opts.count(3)) return;
        uint32_t id, t1, t2, preferred, valid;
        Bytes address;
        if (!parseIa(opts[3], id, t1, t2, address, preferred, valid)) return;
        uint32_t transaction = (uint32_t(b[1]) << 16) | (uint32_t(b[2]) << 8) | b[3];
        if (par("server").boolValue()) {
            if (port != 546 || (b[0] != 1 && b[0] != 3 && b[0] != 5 && b[0] != 6)) return;
            Bytes configured = addressBytes(par("address").stringValue());
            if (b[0] == 5 || b[0] == 6) {
                bool rebind = b[0] == 6;
                if (!leaseCommitted || simTime() >= serverValidUntil ||
                    clientDuid != opts[1] || id != clientIaid || address != configured ||
                    (rebind ? opts.count(2) != 0 : (!opts.count(2) || opts[2] != duid))) return;
                if (rebind) ++rebindReceived; else ++renewReceived;
                if (!par("respond").boolValue() ||
                    !par(rebind ? "answerRebind" : "answerRenew").boolValue()) return;
            }
            else if (b[0] == 1) {
                if (opts.count(2) || !address.empty() ||
                    (!clientDuid.empty() && (clientDuid != opts[1] || clientIaid != id))) return;
                ++solicits;
                clientDuid = opts[1]; clientIaid = id;
                if (!par("respond").boolValue()) return;
            }
            else {
                if (!opts.count(2) || opts[2] != duid || clientDuid != opts[1] ||
                    address != configured || id != clientIaid || !par("respond").boolValue()) return;
                ++requests;
            }
            Bytes response = header(b[0] == 1 ? 2 : 7, transaction);
            option(response, 1, opts[1]); option(response, 2, duid);
            option(response, 3, ia(id, configured, true));
            sendBytes(response, src, 546);
            if (b[0] == 1) ++adverts;
            else {
                leaseCommitted = true;
                serverValidUntil = simTime() + par("validLifetime").intValue();
                ++replies;
            }
            return;
        }
        if (port != 547 || transaction != xid || opts[1] != duid || !opts.count(2) ||
            opts[2].size() != 10 || opts[2][0] != 0 || opts[2][1] != 3 ||
            opts[2][2] != 0 || opts[2][3] != 1 || id != uint32_t(par("iaid").intValue()) ||
            !t1 || t1 >= t2 || t2 >= preferred || preferred > valid || address.size() != 16) return;
        if (state == State::Soliciting && b[0] == 2) {
            serverDuid = opts[2]; offered = opts[3]; ++adverts;
            sendClient(true);
        }
        else if (state == State::Requesting && b[0] == 7 && opts[2] == serverDuid &&
                 opts[3] == offered) {
            lease = addressFrom(address);
            auto data = ie->getProtocolDataForUpdate<Ipv6InterfaceData>();
            if (data->hasAddress(lease)) return;
            data->assignAddress(lease, true, simTime() + valid, simTime() + preferred);
            auto nd = check_and_cast<SimIpv6NeighbourDiscovery *>(getModuleByPath("^.ipv6.neighbourDiscovery"));
            nd->startLeaseDad(lease, ie);
            ++replies; state = State::Dad;
            setLeaseTimers(t1, t2, valid);
            scheduleAt(simTime() + 1, timer);
        }
        else if (par("manageLease").boolValue() && b[0] == 7 &&
                 (state == State::Renewing || state == State::Rebinding) &&
                 (state == State::Rebinding || opts[2] == serverDuid) &&
                 address == addressBytes(lease.str().c_str())) {
            auto data = ie->getProtocolDataForUpdate<Ipv6InterfaceData>();
            if (!data->hasAddress(lease) || data->isTentativeAddress(lease)) return;
            cancelEvent(timer);
            serverDuid = opts[2];
            data->updateMatchingAddressExpiryTimes(lease, 128, simTime() + valid, simTime() + preferred);
            setLeaseTimers(t1, t2, valid);
            ++replies; ++updates; state = State::Bound;
            scheduleAt(renewAt, timer);
        }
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
        recordScalar("iaNaSolicits", solicits); recordScalar("iaNaAdverts", adverts);
        recordScalar("iaNaRequests", requests); recordScalar("iaNaReplies", replies);
        recordScalar("iaNaRenewSent", renews); recordScalar("iaNaRebindSent", rebinds);
        recordScalar("iaNaRenewReceived", renewReceived); recordScalar("iaNaRebindReceived", rebindReceived);
        recordScalar("iaNaLeaseUpdates", updates); recordScalar("iaNaExpired", expired);
        bool assigned = (state == State::Bound || state == State::Renewing || state == State::Rebinding)
                        && ie->getProtocolData<Ipv6InterfaceData>()->hasAddress(lease)
                        && !ie->getProtocolData<Ipv6InterfaceData>()->isTentativeAddress(lease);
        recordScalar("iaNaBound", assigned ? 1 : 0);
        for (int i = 0; i < 4; ++i) {
            uint32_t wordValue = 0;
            if (assigned) {
                auto str = lease.str();
                Bytes bytes = addressBytes(str.c_str());
                wordValue = get32(bytes, i * 4);
            }
            recordScalar(("iaNaAddressWord" + std::to_string(i)).c_str(), double(wordValue));
        }
        ApplicationBase::finish();
    }
  public:
    ~SimDhcpv6IaNa() override { if (timer) cancelAndDelete(timer); }
};
Define_Module(SimDhcpv6IaNa);
