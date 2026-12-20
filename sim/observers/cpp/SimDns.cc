// SPDX-License-Identifier: LGPL-3.0-or-later
// Bounded authoritative A lookup over native INET UDP/IPv4.
#include <arpa/inet.h>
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

class SimDns final : public ApplicationBase, public UdpSocket::ICallback {
    using Bytes = std::vector<uint8_t>;
    struct Query {
        uint16_t id = 0;
        uint16_t flags = 0;
        uint16_t type = 0;
        uint16_t qclass = 0;
        std::string name;
        Bytes question;
    };
    UdpSocket socket;
    cMessage *timer = nullptr;
    Ipv4Address serverAddress;
    Bytes serverAddressBytes = Bytes(4);
    Bytes recordAddress = Bytes(4);
    std::string queryName;
    Bytes queryQuestion;
    uint16_t transaction = 0;
    int queriesSent = 0, repliesReceived = 0, queriesReceived = 0;
    int answersSent = 0, nxDomainSent = 0, notImpSent = 0;
    int rcode = -1, answerCount = 0, answerTtl = 0;
    std::array<uint32_t, 4> answerWords{};

    static uint16_t get16(const Bytes& bytes, size_t offset) {
        return (uint16_t(bytes.at(offset)) << 8) | bytes.at(offset + 1);
    }
    static uint32_t get32(const Bytes& bytes, size_t offset) {
        return (uint32_t(bytes.at(offset)) << 24) | (uint32_t(bytes.at(offset + 1)) << 16)
             | (uint32_t(bytes.at(offset + 2)) << 8) | bytes.at(offset + 3);
    }
    static void put16(Bytes& bytes, uint16_t value) {
        bytes.push_back(uint8_t(value >> 8)); bytes.push_back(uint8_t(value));
    }
    static void put32(Bytes& bytes, uint32_t value) {
        for (int shift = 24; shift >= 0; shift -= 8) bytes.push_back(uint8_t(value >> shift));
    }
    static Bytes encodeName(const char *text) {
        std::string name(text);
        if (name.empty() || name.size() > 253 || name.back() == '.')
            throw cRuntimeError("DNS profile requires a non-root name without a trailing dot");
        Bytes result;
        size_t start = 0;
        while (start < name.size()) {
            size_t end = name.find('.', start);
            if (end == std::string::npos) end = name.size();
            size_t length = end - start;
            if (!length || length > 63 || name[start] == '-' || name[end - 1] == '-')
                throw cRuntimeError("DNS profile contains an invalid label");
            result.push_back(uint8_t(length));
            for (size_t i = start; i < end; ++i) {
                unsigned char ch = static_cast<unsigned char>(name[i]);
                if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-'))
                    throw cRuntimeError("DNS profile accepts lowercase ASCII hostname labels only");
                result.push_back(ch);
            }
            start = end + 1;
        }
        result.push_back(0);
        if (result.size() > 255) throw cRuntimeError("DNS wire name exceeds 255 octets");
        return result;
    }
    static bool decodeName(const Bytes& bytes, size_t& pos, std::string& name,
                           bool allowQuestionPointer = false) {
        size_t cursor = pos;
        name.clear();
        while (cursor < bytes.size()) {
            uint8_t length = bytes[cursor++];
            if (length == 0) { pos = cursor; return !name.empty(); }
            if ((length & 0xc0) == 0xc0) {
                if (!allowQuestionPointer || cursor >= bytes.size()) return false;
                uint16_t target = uint16_t(length & 0x3f) << 8 | bytes[cursor++];
                if (target != 12 || target >= pos) return false;
                size_t pointer = target;
                std::string prefix;
                if (!decodeName(bytes, pointer, prefix, false) || pointer > pos) return false;
                pos = cursor;
                name = prefix;
                return true;
            }
            if ((length & 0xc0) || length > 63 || length > bytes.size() - cursor) return false;
            if (!name.empty()) name.push_back('.');
            for (size_t i = 0; i < length; ++i) {
                unsigned char ch = bytes[cursor++];
                if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-'))
                    return false;
                name.push_back(char(ch));
            }
        }
        return false;
    }
    static bool parseQuery(const Bytes& bytes, Query& query) {
        if (bytes.size() < 17 || bytes.size() > 512) return false;
        query.id = get16(bytes, 0); query.flags = get16(bytes, 2);
        if ((query.flags & ~uint16_t(0x0100)) || get16(bytes, 4) != 1 || get16(bytes, 6)
                || get16(bytes, 8) || get16(bytes, 10)) return false;
        size_t pos = 12;
        if (!decodeName(bytes, pos, query.name) || bytes.size() != pos + 4) return false;
        query.type = get16(bytes, pos); query.qclass = get16(bytes, pos + 2);
        query.question.assign(bytes.begin() + 12, bytes.end());
        return true;
    }
    static Bytes readPacket(Packet *packet) {
        return packet->peekDataAsBytes()->getBytes();
    }
    void sendPacket(const Bytes& bytes, const L3Address& destination, int port) {
        auto packet = new Packet("DNS-message");
        packet->insertAtBack(makeShared<BytesChunk>(bytes));
        socket.sendTo(packet, destination, port);
    }
    void sendQuery() {
        transaction = uint16_t(getId() + queriesSent);
        Bytes message;
        put16(message, transaction); put16(message, 0x0100);
        put16(message, 1); put16(message, 0); put16(message, 0); put16(message, 0);
        message.insert(message.end(), queryQuestion.begin(), queryQuestion.end());
        sendPacket(message, L3Address(serverAddress), par("serverPort").intValue());
        ++queriesSent;
    }
    Bytes makeResponse(const Query& query, uint8_t responseCode) const {
        bool answer = responseCode == 0;
        Bytes response;
        put16(response, query.id);
        put16(response, uint16_t(0x8400 | (query.flags & 0x0100) | responseCode));
        put16(response, 1); put16(response, answer ? 1 : 0); put16(response, 0); put16(response, 0);
        response.insert(response.end(), query.question.begin(), query.question.end());
        if (answer) {
            response.push_back(0xc0); response.push_back(0x0c);
            put16(response, 1); put16(response, 1);
            put32(response, uint32_t(par("recordTtl").intValue()));
            put16(response, 4);
            response.insert(response.end(), recordAddress.begin(), recordAddress.end());
        }
        return response;
    }
    void handleServerPacket(const Bytes& bytes, const L3Address& source, int sourcePort) {
        Query query;
        if (!parseQuery(bytes, query)) return;
        ++queriesReceived;
        uint8_t responseCode;
        if (query.type != 1 || query.qclass != 1) { responseCode = 4; ++notImpSent; }
        else if (query.name == std::string(par("recordName").stringValue())) {
            responseCode = 0; ++answersSent;
        }
        else { responseCode = 3; ++nxDomainSent; }
        sendPacket(makeResponse(query, responseCode), source, sourcePort);
    }
    bool parseResponse(const Bytes& bytes) {
        if (bytes.size() < 17 || bytes.size() > 512 || get16(bytes, 0) != transaction) return false;
        uint16_t flags = get16(bytes, 2), qd = get16(bytes, 4), an = get16(bytes, 6);
        uint8_t code = uint8_t(flags & 0x000f);
        if ((flags & 0x8000) == 0 || (flags & 0x7800) || (flags & 0x0280)
                || !(flags & 0x0400) || (flags & 0x0070) || qd != 1
                || !(flags & 0x0100)
                || get16(bytes, 8) || get16(bytes, 10)) return false;
        size_t pos = 12;
        std::string name;
        if (!decodeName(bytes, pos, name) || name != queryName || bytes.size() < pos + 4
                || bytes[pos] != queryQuestion[queryQuestion.size() - 4]
                || bytes[pos + 1] != queryQuestion[queryQuestion.size() - 3]
                || get16(bytes, pos + 2) != 1) return false;
        pos += 4;
        if (code == 3 && an == 0 && pos == bytes.size()) {
            rcode = code; answerCount = 0; answerTtl = 0; ++repliesReceived; return true;
        }
        if (code != 0 || an != 1 || pos + 12 > bytes.size()) return false;
        if (bytes[pos] != 0xc0 || bytes[pos + 1] != 0x0c) return false;
        pos += 2;
        if (get16(bytes, pos) != 1 || get16(bytes, pos + 2) != 1) return false;
        uint32_t ttl = get32(bytes, pos + 4);
        pos += 8;
        if (get16(bytes, pos) != 4 || pos + 6 != bytes.size()) return false;
        pos += 2;
        for (size_t i = 0; i < 4; ++i) answerWords[i] = bytes[pos + i];
        rcode = code; answerCount = 1; answerTtl = int(ttl); ++repliesReceived; return true;
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) timer = new cMessage("dns-query");
    }
    void handleStartOperation(LifecycleOperation *) override {
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        bool server = par("server").boolValue();
        socket.bind(server ? par("listenPort").intValue() : -1);
        socket.setTimeToLive(64);
        if (server) {
            if (inet_pton(AF_INET, par("recordAddress").stringValue(), recordAddress.data()) != 1)
                throw cRuntimeError("invalid explicit DNS A record address");
            (void)encodeName(par("recordName").stringValue());
        }
        else {
            if (inet_pton(AF_INET, par("serverAddress").stringValue(), serverAddressBytes.data()) != 1)
                throw cRuntimeError("invalid explicit DNS server address");
            serverAddress = Ipv4Address(get32(serverAddressBytes, 0));
            queryName = par("queryName").stringValue();
            queryQuestion = encodeName(queryName.c_str());
            put16(queryQuestion, 1); put16(queryQuestion, 1);
            if (!repliesReceived)
                scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
        }
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) { socket.processMessage(msg); return; }
        sendQuery();
    }
    void socketDataArrived(UdpSocket *, Packet *packet) override {
        L3Address source = packet->getTag<L3AddressInd>()->getSrcAddress();
        int sourcePort = packet->getTag<L4PortInd>()->getSrcPort();
        Bytes bytes = readPacket(packet);
        delete packet;
        if (par("server").boolValue()) {
            if (source.getType() == L3Address::IPv4) handleServerPacket(bytes, source, sourcePort);
            return;
        }
        if (source.getType() != L3Address::IPv4 || source.toIpv4() != serverAddress
                || sourcePort != par("serverPort").intValue()) return;
        if (queriesSent && !repliesReceived) parseResponse(bytes);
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
        recordScalar("dnsQueriesSent", queriesSent);
        recordScalar("dnsRepliesReceived", repliesReceived);
        recordScalar("dnsRcode", rcode);
        recordScalar("dnsAnswerCount", answerCount);
        recordScalar("dnsAnswerTtl", answerTtl);
        for (size_t i = 0; i < answerWords.size(); ++i)
            recordScalar(("dnsAnswerOctet" + std::to_string(i)).c_str(), answerWords[i]);
        recordScalar("dnsQueriesReceived", queriesReceived);
        recordScalar("dnsAnswersSent", answersSent);
        recordScalar("dnsNxDomainSent", nxDomainSent);
        recordScalar("dnsNotImpSent", notImpSent);
        cancelAndDelete(timer); timer = nullptr;
        ApplicationBase::finish();
    }
  public:
    ~SimDns() override { if (timer) cancelAndDelete(timer); }
};

Define_Module(SimDns);
