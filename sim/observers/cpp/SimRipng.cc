// SPDX-License-Identifier: LGPL-3.0-or-later
// Bounded native RIPng implementation for the direct IPv6 router-pair profile.
#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "inet/applications/base/ApplicationBase.h"
#include "inet/common/ModuleAccess.h"
#include "inet/common/ModuleRefByPar.h"
#include "inet/common/packet/Packet.h"
#include "inet/common/packet/chunk/BytesChunk.h"
#include "inet/linklayer/common/InterfaceTag_m.h"
#include "inet/networklayer/common/HopLimitTag_m.h"
#include "inet/networklayer/common/InterfaceMatcher.h"
#include "inet/networklayer/common/L3AddressTag_m.h"
#include "inet/networklayer/common/NetworkInterface.h"
#include "inet/networklayer/contract/IInterfaceTable.h"
#include "inet/networklayer/contract/IL3AddressType.h"
#include "inet/networklayer/contract/IRoute.h"
#include "inet/networklayer/contract/IRoutingTable.h"
#include "inet/networklayer/contract/ipv6/Ipv6Address.h"
#include "inet/transportlayer/common/L4PortTag_m.h"
#include "inet/transportlayer/contract/udp/UdpSocket.h"

using namespace inet;
using namespace omnetpp;

class SimRipng final : public ApplicationBase, public UdpSocket::ICallback {
    enum InterfaceMode { NO_RIP, PASSIVE, NO_SPLIT_HORIZON, SPLIT_HORIZON, POISON_REVERSE };
    struct InterfacePolicy {
        NetworkInterface *interface = nullptr;
        int metric = 1;
        InterfaceMode mode = NO_RIP;
    };
    struct LearnedRoute {
        Ipv6Address prefix;
        int prefixLength = 0;
        NetworkInterface *interface = nullptr;
        IRoute *installed = nullptr;
        L3Address nextHop;
        L3Address from;
        uint16_t routeTag = 0;
        int metric = 16;
        simtime_t lastUpdate = SIMTIME_ZERO;
        simtime_t invalidAt = SIMTIME_ZERO;
        bool valid = false;
    };
    struct Advertisement {
        Ipv6Address prefix;
        int prefixLength = 0;
        uint16_t routeTag = 0;
        int metric = 16;
        NetworkInterface *learnedOn = nullptr;
    };

    ModuleRefByPar<IInterfaceTable> ift;
    ModuleRefByPar<IRoutingTable> rt;
    const IL3AddressType *addressType = nullptr;
    UdpSocket socket;
    cMessage *startupTimer = nullptr;
    cMessage *updateTimer = nullptr;
    cMessage *triggerTimer = nullptr;
    std::map<int, InterfacePolicy> policies;
    std::set<std::string> localPrefixes;
    std::map<std::string, LearnedRoute> learnedRoutes;
    simtime_t updateInterval = SIMTIME_ZERO;
    simtime_t routeExpiryTime = SIMTIME_ZERO;
    simtime_t routePurgeTime = SIMTIME_ZERO;
    simtime_t holdDownTime = SIMTIME_ZERO;
    simtime_t triggerDelay = SIMTIME_ZERO;
    int udpPort = 521;
    bool triggeredUpdate = true;
    bool running = false;
    uint64_t requestsSent = 0;
    uint64_t responsesSent = 0;
    uint64_t responsesReceived = 0;
    uint64_t routesLearned = 0;
    uint64_t malformed = 0;

    static uint16_t read16(const uint8_t *p) {
        return (uint16_t(p[0]) << 8) | uint16_t(p[1]);
    }

    static uint32_t read32(const uint8_t *p) {
        return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16)
             | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
    }

    static void write16(std::vector<uint8_t>& data, size_t offset, uint16_t value) {
        data[offset] = uint8_t(value >> 8);
        data[offset + 1] = uint8_t(value);
    }

    static void writeAddress(std::vector<uint8_t>& data, size_t offset, const Ipv6Address& address) {
        const uint32_t *words = address.words();
        for (int word = 0; word < 4; ++word)
            for (int octet = 0; octet < 4; ++octet)
                data[offset + word * 4 + octet] = uint8_t(words[word] >> (24 - octet * 8));
    }

    static Ipv6Address readAddress(const uint8_t *p) {
        return Ipv6Address(read32(p), read32(p + 4), read32(p + 8), read32(p + 12));
    }

    static std::string routeKey(const Ipv6Address& prefix, int prefixLength) {
        return prefix.str() + "/" + std::to_string(prefixLength);
    }

    InterfacePolicy policyFor(const NetworkInterface *interface) const {
        auto found = policies.find(interface->getInterfaceId());
        return found == policies.end() ? InterfacePolicy{} : found->second;
    }

    void readInterfacePolicies() {
        policies.clear();
        cXMLElementList elements = par("ripConfig").xmlValue()->getChildrenByTagName("interface");
        InterfaceMatcher matcher(elements);
        for (int index = 0; index < ift->getNumInterfaces(); ++index) {
            NetworkInterface *interface = ift->getInterface(index);
            if (!interface->isMulticast() || interface->isLoopback())
                continue;
            InterfacePolicy policy;
            policy.interface = interface;
            int match = matcher.findMatchingSelector(interface);
            if (match >= 0) {
                policy.mode = POISON_REVERSE;
                cXMLElement *element = elements[match];
                const char *metric = element->getAttribute("metric");
                if (metric) {
                    policy.metric = atoi(metric);
                    if (policy.metric < 1 || policy.metric > 15)
                        throw cRuntimeError("RIPng: interface metric must be in [1,15]");
                }
                const char *mode = element->getAttribute("mode");
                if (mode) {
                    if (!strcmp(mode, "NoRIP")) policy.mode = NO_RIP;
                    else if (!strcmp(mode, "PASSIVE")) policy.mode = PASSIVE;
                    else if (!strcmp(mode, "NoSplitHorizon")) policy.mode = NO_SPLIT_HORIZON;
                    else if (!strcmp(mode, "SplitHorizon")) policy.mode = SPLIT_HORIZON;
                    else if (!strcmp(mode, "SplitHorizonPoisonedReverse")
                             || !strcmp(mode, "SplitHorizonPoisonReverse")) policy.mode = POISON_REVERSE;
                    else throw cRuntimeError("RIPng: unknown interface mode %s", mode);
                }
            }
            policies[interface->getInterfaceId()] = policy;
        }
    }

    static NetworkInterface *connectedInterface(const IRoute *route) {
        auto source = route->getSourceType();
        if (source != IRoute::MANUAL && source != IRoute::IFACENETMASK
                && source != IRoute::OWN_ADV_PREFIX)
            return nullptr;
        if (!route->getNextHopAsGeneric().isUnspecified())
            return nullptr;
        return route->getInterface();
    }

    void collectLocalPrefixes() {
        localPrefixes.clear();
        for (int index = 0; index < rt->getNumRoutes(); ++index) {
            IRoute *route = rt->getRoute(index);
            auto interface = connectedInterface(route);
            L3Address destination = route->getDestinationAsGeneric();
            if (!interface || destination.getType() != L3Address::IPv6)
                continue;
            int prefixLength = route->getPrefixLength();
            if (prefixLength <= 0 || prefixLength > 128 || !destination.toIpv6().isGlobal())
                continue;
            localPrefixes.insert(routeKey(destination.toIpv6().getPrefix(prefixLength), prefixLength));
        }
    }

    void sendPacket(const std::vector<uint8_t>& payload, const L3Address& destination,
                    int destinationPort, NetworkInterface *interface) {
        if (!interface || payload.size() < 4)
            return;
        auto packet = new Packet(payload[0] == 1 ? "RIPng request" : "RIPng response");
        packet->insertAtBack(makeShared<BytesChunk>(payload));
        packet->addTagIfAbsent<InterfaceReq>()->setInterfaceId(interface->getInterfaceId());
        packet->addTagIfAbsent<L3AddressReq>()->setSrcAddress(addressType->getLinkLocalAddress(interface));
        socket.setTimeToLive(255);
        socket.sendTo(packet, destination, destinationPort);
        if (payload[0] == 1)
            ++requestsSent;
        else
            ++responsesSent;
    }

    std::vector<Advertisement> advertisementsFor(NetworkInterface *outgoing) const {
        std::map<std::string, Advertisement> byPrefix;
        for (int index = 0; index < rt->getNumRoutes(); ++index) {
            IRoute *route = rt->getRoute(index);
            auto interface = connectedInterface(route);
            L3Address destination = route->getDestinationAsGeneric();
            if (!interface || destination.getType() != L3Address::IPv6)
                continue;
            InterfacePolicy sourcePolicy = policyFor(interface);
            if (sourcePolicy.mode == NO_RIP)
                continue;
            int prefixLength = route->getPrefixLength();
            if (prefixLength <= 0 || prefixLength > 128 || !destination.toIpv6().isGlobal())
                continue;
            auto prefix = destination.toIpv6().getPrefix(prefixLength);
            auto key = routeKey(prefix, prefixLength);
            byPrefix[key] = Advertisement{prefix, prefixLength, 0, sourcePolicy.metric, nullptr};
        }
        for (const auto& pair : learnedRoutes) {
            const LearnedRoute& route = pair.second;
            if (route.valid || simTime() < route.invalidAt + routePurgeTime) {
                int metric = route.valid ? route.metric : 16;
                if (route.interface == outgoing) {
                    InterfaceMode mode = policyFor(outgoing).mode;
                    if (mode == SPLIT_HORIZON)
                        continue;
                    if (mode == POISON_REVERSE)
                        metric = 16;
                }
                byPrefix[pair.first] = Advertisement{route.prefix, route.prefixLength,
                                                     route.routeTag, metric, route.interface};
            }
        }
        std::vector<Advertisement> result;
        result.reserve(byPrefix.size());
        for (const auto& pair : byPrefix)
            result.push_back(pair.second);
        return result;
    }

    void sendRoutes(NetworkInterface *interface, const L3Address& destination,
                    int destinationPort, bool responseToRequest) {
        InterfaceMode mode = policyFor(interface).mode;
        if (mode == NO_RIP || mode == PASSIVE)
            return;
        auto routes = advertisementsFor(interface);
        constexpr size_t headerLength = 4;
        constexpr size_t entryLength = 20;
        constexpr size_t maximumEntries = 60;
        if (routes.empty())
            routes.push_back(Advertisement{Ipv6Address(), 0, 0, 16, nullptr});
        for (size_t first = 0; first < routes.size(); first += maximumEntries) {
            size_t count = std::min(maximumEntries, routes.size() - first);
            std::vector<uint8_t> payload(headerLength + count * entryLength, 0);
            payload[0] = 2; // Response
            payload[1] = 1; // RIPng version
            for (size_t i = 0; i < count; ++i) {
                const Advertisement& route = routes[first + i];
                size_t offset = headerLength + i * entryLength;
                writeAddress(payload, offset, route.prefix);
                write16(payload, offset + 16, route.routeTag);
                payload[offset + 18] = uint8_t(route.prefixLength);
                payload[offset + 19] = uint8_t(std::clamp(route.metric, 1, 16));
            }
            sendPacket(payload, destination, destinationPort, interface);
        }
        (void)responseToRequest;
    }

    void sendRequest(NetworkInterface *interface) {
        if (policyFor(interface).mode == NO_RIP || policyFor(interface).mode == PASSIVE)
            return;
        std::vector<uint8_t> payload(24, 0);
        payload[0] = 1; // Request
        payload[1] = 1; // RIPng version
        payload[23] = 16; // Whole-table request, ::/0 with infinity metric
        sendPacket(payload, addressType->getLinkLocalRIPRoutersMulticastAddress(), udpPort, interface);
    }

    IRoute *installRoute(const Ipv6Address& prefix, int prefixLength,
                         NetworkInterface *interface, const L3Address& nextHop, int metric) {
        IRoute *route = rt->createRoute();
        route->setDestination(L3Address(prefix));
        route->setPrefixLength(prefixLength);
        route->setNextHop(nextHop);
        route->setInterface(interface);
        route->setMetric(metric);
        route->setAdminDist(IRoute::dRIP);
        route->setSourceType(IRoute::RIP);
        route->setSource(this);
        rt->addRoute(route);
        return route;
    }

    void removeInstalledRoute(LearnedRoute& route) {
        if (route.installed) {
            rt->deleteRoute(route.installed);
            route.installed = nullptr;
        }
    }

    void invalidateRoute(LearnedRoute& route) {
        if (!route.valid)
            return;
        removeInstalledRoute(route);
        route.valid = false;
        route.metric = 16;
        route.invalidAt = simTime();
        triggerUpdateNow();
    }

    void updateLearnedRoute(const Ipv6Address& prefix, int prefixLength,
                            uint16_t routeTag, int metric, NetworkInterface *interface,
                            const L3Address& nextHop, const L3Address& source) {
        std::string key = routeKey(prefix, prefixLength);
        if (localPrefixes.count(key))
            return;
        auto found = learnedRoutes.find(key);
        if (metric >= 16) {
            if (found != learnedRoutes.end() && found->second.valid && found->second.from == source)
                invalidateRoute(found->second);
            return;
        }
        if (found != learnedRoutes.end()) {
            LearnedRoute& existing = found->second;
            if (!existing.valid && holdDownTime > SIMTIME_ZERO
                    && simTime() < existing.invalidAt + holdDownTime)
                return;
            if (existing.valid && existing.from != source && metric >= existing.metric)
                return;
            if (existing.valid && existing.from == source && metric == existing.metric) {
                existing.lastUpdate = simTime();
                existing.nextHop = nextHop;
                return;
            }
            removeInstalledRoute(existing);
            existing.prefix = prefix;
            existing.prefixLength = prefixLength;
            existing.interface = interface;
            existing.nextHop = nextHop;
            existing.from = source;
            existing.routeTag = routeTag;
            existing.metric = metric;
            existing.lastUpdate = simTime();
            existing.valid = true;
            existing.installed = installRoute(prefix, prefixLength, interface, nextHop, metric);
        }
        else {
            LearnedRoute route;
            route.prefix = prefix;
            route.prefixLength = prefixLength;
            route.interface = interface;
            route.nextHop = nextHop;
            route.from = source;
            route.routeTag = routeTag;
            route.metric = metric;
            route.lastUpdate = simTime();
            route.valid = true;
            route.installed = installRoute(prefix, prefixLength, interface, nextHop, metric);
            learnedRoutes.emplace(key, route);
        }
        ++routesLearned;
        triggerUpdateNow();
    }

    void expireRoutes() {
        for (auto& pair : learnedRoutes) {
            LearnedRoute& route = pair.second;
            if (route.valid && simTime() >= route.lastUpdate + routeExpiryTime)
                invalidateRoute(route);
        }
        for (auto it = learnedRoutes.begin(); it != learnedRoutes.end();) {
            if (!it->second.valid && simTime() >= it->second.invalidAt + routePurgeTime)
                it = learnedRoutes.erase(it);
            else
                ++it;
        }
    }

    void triggerUpdateNow() {
        if (triggeredUpdate && running && !triggerTimer->isScheduled())
            scheduleAfter(triggerDelay, triggerTimer);
    }

    void startRouting() {
        if (running)
            return;
        readInterfacePolicies();
        collectLocalPrefixes();
        socket.setOutputGate(gate("socketOut"));
        socket.setCallback(this);
        socket.setReuseAddress(true);
        socket.setMulticastLoop(false);
        socket.bind(udpPort);
        for (const auto& pair : policies)
            if (pair.second.mode != NO_RIP && pair.second.mode != PASSIVE)
                socket.joinMulticastGroup(addressType->getLinkLocalRIPRoutersMulticastAddress(),
                                          pair.first);
        running = true;
        for (const auto& pair : policies)
            if (pair.second.mode != NO_RIP && pair.second.mode != PASSIVE)
                sendRequest(pair.second.interface);
        scheduleAfter(updateInterval, updateTimer);
    }

    void stopRouting() {
        if (startupTimer && startupTimer->isScheduled())
            cancelEvent(startupTimer);
        if (updateTimer) cancelEvent(updateTimer);
        if (triggerTimer) cancelEvent(triggerTimer);
        if (running) {
            socket.close();
            socket.setCallback(nullptr);
        }
        for (auto& pair : learnedRoutes)
            removeInstalledRoute(pair.second);
        learnedRoutes.clear();
        running = false;
    }

    void processDatagram(Packet *packet) {
        if (!packet->findTag<L3AddressInd>() || !packet->findTag<L4PortInd>()
                || !packet->findTag<InterfaceInd>()) {
            ++malformed;
            delete packet;
            return;
        }
        L3Address source = packet->getTag<L3AddressInd>()->getSrcAddress();
        int sourcePort = packet->getTag<L4PortInd>()->getSrcPort();
        int destinationPort = packet->getTag<L4PortInd>()->getDestPort();
        NetworkInterface *interface = ift->getInterfaceById(
            packet->getTag<InterfaceInd>()->getInterfaceId());
        auto hopLimit = packet->findTag<HopLimitInd>();
        auto bytesChunk = packet->peekDataAsBytes();
        std::vector<uint8_t> payload = bytesChunk->getBytes();
        delete packet;
        if (!interface || source.getType() != L3Address::IPv6 || !source.isLinkLocal()
                || sourcePort != udpPort || destinationPort != udpPort || !hopLimit
                || hopLimit->getHopLimit() != 255 || payload.size() < 4
                || (payload.size() - 4) % 20 || payload[1] != 1
                || payload[2] != 0 || payload[3] != 0
                || (payload[0] != 1 && payload[0] != 2)) {
            ++malformed;
            return;
        }
        InterfaceMode mode = policyFor(interface).mode;
        if (mode == NO_RIP)
            return;
        if (payload[0] == 1) {
            if (payload.size() == 24 && readAddress(payload.data() + 4).isUnspecified()
                    && read16(payload.data() + 20) == 0 && payload[22] == 0
                    && payload[23] == 16)
                sendRoutes(interface, source, sourcePort, true);
            return;
        }

        ++responsesReceived;
        L3Address nextHop = source;
        struct ParsedRoute {
            Ipv6Address prefix;
            int prefixLength;
            uint16_t routeTag;
            int metric;
            L3Address nextHop;
        };
        std::vector<ParsedRoute> parsed;
        for (size_t offset = 4; offset < payload.size(); offset += 20) {
            Ipv6Address address = readAddress(payload.data() + offset);
            uint16_t routeTag = read16(payload.data() + offset + 16);
            int prefixLength = payload[offset + 18];
            int metric = payload[offset + 19];
            if (metric == 255) {
                if (routeTag != 0 || prefixLength != 0
                        || (!address.isUnspecified() && !address.isLinkLocal())) {
                    ++malformed;
                    return;
                }
                nextHop = address.isUnspecified() ? source : L3Address(address);
                continue;
            }
            if (prefixLength > 128 || metric < 1 || metric > 16
                    || address.isUnspecified() || address.isLinkLocal() || address.isMulticast()) {
                ++malformed;
                return;
            }
            parsed.push_back(ParsedRoute{address.getPrefix(prefixLength), prefixLength,
                                         routeTag, metric, nextHop});
        }
        int interfaceMetric = std::max(policyFor(interface).metric, 1);
        for (const auto& route : parsed) {
            int metric = std::min(route.metric + interfaceMetric, 16);
            updateLearnedRoute(route.prefix, route.prefixLength, route.routeTag,
                               metric, interface, route.nextHop, source);
        }
    }

  protected:
    int numInitStages() const override { return NUM_INIT_STAGES; }

    void initialize(int stage) override {
        ApplicationBase::initialize(stage);
        if (stage == INITSTAGE_LOCAL) {
            ift.reference(this, "interfaceTableModule", true);
            rt.reference(this, "routingTableModule", true);
            addressType = rt->getRouterIdAsGeneric().getAddressType();
            startupTimer = new cMessage("RIPng-startup");
            updateTimer = new cMessage("RIPng-update");
            triggerTimer = new cMessage("RIPng-triggered-update");
        }
    }

    void handleStartOperation(LifecycleOperation *) override {
        if (strcmp(par("mode").stringValue(), "RIPng") != 0)
            throw cRuntimeError("SimRipng requires mode=RIPng");
        udpPort = par("udpPort").intValue();
        updateInterval = par("updateInterval");
        routeExpiryTime = par("routeExpiryTime");
        routePurgeTime = par("routePurgeTime");
        holdDownTime = par("holdDownTime");
        triggerDelay = par("triggeredUpdateDelay");
        triggeredUpdate = par("triggeredUpdate").boolValue();
        if (udpPort != 521 || updateInterval <= SIMTIME_ZERO || routeExpiryTime <= updateInterval
                || routePurgeTime <= SIMTIME_ZERO || holdDownTime < SIMTIME_ZERO
                || triggerDelay < SIMTIME_ZERO || triggerDelay > updateInterval)
            throw cRuntimeError("SimRipng timer or UDP port is outside the bounded profile");
        rescheduleAfter(par("startupTime"), startupTimer);
    }

    void handleMessageWhenUp(cMessage *message) override {
        if (message == startupTimer)
            startRouting();
        else if (message == updateTimer) {
            expireRoutes();
            for (const auto& pair : policies)
                if (pair.second.mode != NO_RIP && pair.second.mode != PASSIVE)
                    sendRoutes(pair.second.interface,
                               addressType->getLinkLocalRIPRoutersMulticastAddress(),
                               udpPort, false);
            scheduleAfter(updateInterval, updateTimer);
        }
        else if (message == triggerTimer) {
            for (const auto& pair : policies)
                if (pair.second.mode != NO_RIP && pair.second.mode != PASSIVE)
                    sendRoutes(pair.second.interface,
                               addressType->getLinkLocalRIPRoutersMulticastAddress(),
                               udpPort, false);
        }
        else if (socket.belongsToSocket(message))
            socket.processMessage(message);
        else
            delete message;
    }

    void socketDataArrived(UdpSocket *, Packet *packet) override { processDatagram(packet); }
    void socketErrorArrived(UdpSocket *, Indication *indication) override { delete indication; }
    void socketClosed(UdpSocket *) override {}

    void handleStopOperation(LifecycleOperation *) override {
        stopRouting();
        delayActiveOperationFinish(par("stopOperationTimeout"));
    }

    void handleCrashOperation(LifecycleOperation *) override { stopRouting(); }

    void finish() override {
        recordScalar("ripngRequestsSent", requestsSent);
        recordScalar("ripngResponsesSent", responsesSent);
        recordScalar("ripngResponsesReceived", responsesReceived);
        recordScalar("ripngRoutesLearned", routesLearned);
        recordScalar("ripngMalformedMessages", malformed);
        ApplicationBase::finish();
    }

  public:
    ~SimRipng() override {
        if (startupTimer) cancelAndDelete(startupTimer);
        if (updateTimer) cancelAndDelete(updateTimer);
        if (triggerTimer) cancelAndDelete(triggerTimer);
    }
};

Define_Module(SimRipng);
