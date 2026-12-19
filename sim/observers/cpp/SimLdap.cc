// SPDX-License-Identifier: LGPL-3.0-or-later
// LDAPv3 anonymous bind, one base-object search and unbind.
#include <algorithm>
#include <cstdint>
#include <string>
#include <vector>
#include "inet/applications/base/ApplicationBase.h"
#include "inet/common/ModuleAccess.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/transportlayer/contract/tcp/TcpSocket.h"
#include "inet/transportlayer/contract/tcp/TcpCommand_m.h"

using namespace inet;
using namespace omnetpp;

class SimLdap final : public ApplicationBase, public TcpSocket::ICallback {
    TcpSocket socket;
    cMessage *timer = nullptr;
    bool server = false, complete = false, failed = false, connected = false;
    enum Step { Bind, Search, Result, Unbind };
    Step step = Bind;
    int status = -1;
    simtime_t started, lookup;
    std::string input;
    using Text = std::string;

    // Short-form definite BER. Profile limits keep all lengths below 128.
    static Text tlv(unsigned char tag, const Text& value) {
        if (value.size() >= 128) throw cRuntimeError("LDAP profile length exceeded");
        return Text(1, char(tag)) + char(value.size()) + value;
    }
    static Text number(unsigned char tag, int n) { return tlv(tag, Text(1, char(n))); }
    static Text octets(const Text& value) { return tlv(4, value); }
    static Text result(int code) { return number(10, code) + octets("") + octets(""); }
    static Text filterAndAttributes() {
        // baseObject, neverDerefAliases, unlimited size/time, values requested.
        return number(10,0) + number(10,0) + number(2,0) + number(2,0) +
               number(1,0) + tlv(0x87,"objectClass") + tlv(0x30,octets("description"));
    }
    static Text entry(const Text& dn, const Text& description) {
        return octets(dn) + tlv(0x30,tlv(0x30,octets("description") + tlv(0x31,octets(description))));
    }
    static Text anonymousBind() { return number(2,3) + octets("") + tlv(0x80,""); }
    void sendMessage(int id, int tag, const Text& body) {
        const Text data = tlv(0x30, number(2,id) + tlv(tag,body));
        auto packet = new Packet(server ? "LDAP response" : "LDAP request");
        packet->insertAtBack(makeShared<BytesChunk>(std::vector<uint8_t>(data.begin(), data.end())));
        socket.send(packet);
    }
    void reject() {
        failed = true;
        socket.abort();
    }
    void processOperation(int id, int tag, const Text& body) {
        const Text dn = par("baseDn").stringValue();
        if (server) {
            if (step == Bind && id == 1 && tag == 0x60 && body == anonymousBind()) {
                sendMessage(1,0x61,result(0));
                step = Search;
            }
            else if (step == Search && id == 2 && tag == 0x63) {
                if (body.size() < 3 || body[0] != 4) return reject();
                const size_t size = uint8_t(body[1]);
                if (!size || size > 48 || size+2 > body.size() ||
                    body.substr(size+2) != filterAndAttributes()) return reject();
                status = body.substr(2,size) == dn ? 0 : 32;
                if (!status) sendMessage(2,0x64,entry(dn,par("description").stringValue()));
                sendMessage(2,0x65,result(status));
                step = Unbind;
            }
            else if (step == Unbind && id == 3 && tag == 0x42 && body.empty()) {
                complete = true;
                socket.close();
            }
            else reject();
            return;
        }
        if (step == Bind && id == 1 && tag == 0x61 && body == result(0)) {
            lookup = simTime();
            recordScalar("ldapBindElapsedSeconds", (lookup-started).dbl());
            sendMessage(2,0x63,octets(dn) + filterAndAttributes());
            step = Search;
        }
        else if (step == Search && id == 2 && tag == 0x64) {
            // Validate every nested length against the received attribute value.
            const size_t pos = entry(dn,"").size();
            if (body.size() <= pos || body.size() > pos+40 || body != entry(dn,body.substr(pos)))
                return reject();
            EV_INFO << "LDAP " << dn << " description=" << body.substr(pos) << "\n";
            recordScalar("ldapDescriptionBytes", double(body.size()-pos));
            step = Result;
        }
        else if (id == 2 && tag == 0x65 &&
                 ((step == Search && body == result(32)) || (step == Result && body == result(0)))) {
            status = step == Result ? 0 : 32;
            recordScalar("ldapSearchSeconds", (simTime()-lookup).dbl());
            sendMessage(3,0x42,"");
            complete = true;
            socket.close();
        }
        else reject();
    }
  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }
    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            timer = new cMessage("ldap-connect");
            server = par("server").boolValue();
        }
    }
    void handleStartOperation(LifecycleOperation *) override {
        // A stopped/crashed session cannot reuse its INET connection ID.
        if (socket.getState() != TcpSocket::NOT_BOUND) socket.renewSocket();
        connected = complete = failed = false;
        input.clear();
        status = -1;
        step = Bind;
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.bind(L3Address(Ipv4Address(par("localAddress").stringValue())), par("localPort").intValue());
        if (server) socket.listenOnce();
        else scheduleAt(std::max(simTime(), SimTime(par("startTime").doubleValue())), timer);
    }
    void handleMessageWhenUp(cMessage *msg) override {
        if (msg != timer) {
            if (socket.belongsToSocket(msg)) socket.processMessage(msg);
            else delete msg; // Late indication for a previous connection.
            return;
        }
        started = simTime();
        socket.connect(L3Address(Ipv4Address(par("serverAddress").stringValue())), par("serverPort").intValue());
    }
    void socketEstablished(TcpSocket *) override {
        connected = true;
        if (server) return;
        recordScalar("ldapConnectSeconds", (simTime() - started).dbl());
        sendMessage(1,0x60,anonymousBind());
    }
    void socketDataArrived(TcpSocket *, Packet *packet, bool) override {
        const auto chunk = packet->peekDataAsBytes();
        const auto& bytes = chunk->getBytes();
        delete packet;
        if (complete || failed) return;
        if (input.size()+bytes.size() > 512) return reject();
        input.append(bytes.begin(),bytes.end());
        while (!failed && !complete && input.size() >= 2) {
            const size_t length = uint8_t(input[1]);
            if (input[0] != 0x30 || length < 5 || length >= 128) return reject();
            if (input.size() < length+2) return;
            if (input[2] != 2 || input[3] != 1 || uint8_t(input[6])+5 != length) return reject();
            processOperation(uint8_t(input[4]),uint8_t(input[5]),input.substr(7,length-5));
            input.erase(0,length+2);
        }
    }
    void socketAvailable(TcpSocket *s, TcpAvailableInfo *info) override { s->accept(info->getNewSocketId()); }
    void socketPeerClosed(TcpSocket *s) override {
        if (!complete) failed = true;
        if (s->getState() == TcpSocket::PEER_CLOSED) s->close();
    }
    void socketFailure(TcpSocket *, int code) override {
        failed = true;
        recordScalar("ldapTcpError", code);
    }
    void socketStatusArrived(TcpSocket *, TcpStatusInfo *) override {}
    void socketClosed(TcpSocket *) override {}
    void socketDeleted(TcpSocket *) override {}
    void handleStopOperation(LifecycleOperation *) override {
        cancelEvent(timer);
        if (socket.isOpen()) socket.close();
        delayActiveOperationFinish(par("stopOperationTimeout"));
    }
    void handleCrashOperation(LifecycleOperation *operation) override {
        cancelEvent(timer);
        if (operation->getRootModule() != getContainingNode(this)) socket.destroy();
    }
    void finish() override {
        recordScalar("ldapConnected", connected);
        recordScalar("ldapFailed", failed);
        recordScalar("ldapSessionComplete", complete);
        if (status >= 0) recordScalar("ldapResultCode", status);
        ApplicationBase::finish();
    }
  public:
    ~SimLdap() override {
        socket.setCallback(nullptr);
        if (timer) cancelAndDelete(timer);
    }
};

Define_Module(SimLdap);
