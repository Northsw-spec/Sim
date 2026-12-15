// Test-only instrumentation for the pinned Linux INET 4.7.0 ABI.
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <iostream>
#include <sstream>
#include <vector>

#include "inet/networklayer/common/InterfaceTable.h"
#include "inet/networklayer/ipv4/Ipv4InterfaceData.h"
#include "inet/networklayer/ipv4/Ipv4Route.h"
#include "inet/networklayer/ipv4/Ipv4RoutingTable.h"
#include "inet/routing/ospfv2/Ospfv2.h"

namespace inet::ospfv2 {
namespace {

template <typename Function>
Function original(const char *name)
{
    auto address = dlsym(RTLD_NEXT, name);
    if (!address)
        throw cRuntimeError("Carrier probe cannot resolve pinned symbol %s", name);
    return reinterpret_cast<Function>(address);
}

struct Probe : cMessage {
    const bool carrier;
    explicit Probe(bool carrier) : cMessage("ospf-same-carrier-probe"), carrier(carrier) {}
};

struct Delivery {
    Ospfv2 *recipient;
    InterfaceTable *source;
    const NetworkInterfaceChangeDetails *details;
    unsigned count = 0;
};

Delivery *pending = nullptr;
unsigned spfCalls = 0;
unsigned routerLsas = 0;
unsigned networkLsas = 0;
unsigned interfaceUps = 0;

std::ostringstream prefix(const char *kind, Ospfv2 *recipient, const NetworkInterface *port)
{
    std::ostringstream line;
    line << "SIM_OSPF_CARRIER_V1\t" << kind << '\t' << simTime().str()
         << '\t' << cSimulation::getActiveSimulation()->getEventNumber()
         << '\t' << recipient->getFullPath()
         << '\t' << port->getInterfaceFullPath() << '\t' << port->getInterfaceId()
         << '\t' << cComponent::getSignalName(interfaceStateChangedSignal)
         << "\tF_CARRIER\t" << port->hasCarrier() << '\t' << port->isUp();
    return line;
}

void writeSnapshot(const char *kind, Ospfv2 *recipient, const NetworkInterface *port,
              Ospfv2Interface *interface, IIpv4RoutingTable *routingTable)
{
    std::vector<std::string> routes;
    for (int i = 0; i < routingTable->getNumRoutes(); ++i) {
        const auto *route = routingTable->getRoute(i);
        std::ostringstream row;
        row << route->getDestination() << '/' << route->getPrefixLength() << ','
            << route->getGateway() << ',' << route->getInterfaceName() << ','
            << route->getMetric() << ',' << route->getSourceTypeAbbreviation();
        routes.push_back(row.str());
    }
    std::sort(routes.begin(), routes.end());
    auto line = prefix(kind, recipient, port);
    line << '\t' << interface->getState() << '\t' << interface->getNeighborCount()
         << '\t' << spfCalls << '\t' << routerLsas << '\t' << networkLsas << '\t' << interfaceUps << '\t';
    for (unsigned i = 0; i < interface->getNeighborCount(); ++i) {
        const auto *peer = interface->getNeighbor(i);
        line << peer->getNeighborID() << ',' << peer->getStateString() << ';';
    }
    line << '\t';
    for (const auto& route : routes)
        line << route << ';';
    std::cout << line.str() << std::endl;
}

} // namespace

void Ospfv2::handleMessageWhenUp(cMessage *msg)
{
    using Handler = void (*)(Ospfv2 *, cMessage *);
    static auto delegate = original<Handler>(
        "_ZN4inet6ospfv26Ospfv219handleMessageWhenUpEPN7omnetpp8cMessageE");
    const char *mode = std::getenv("SIM_OSPF_CARRIER_PROBE");
    if (auto *probe = dynamic_cast<Probe *>(msg)) {
        const bool expectedCarrier = probe->carrier;
        delete probe;
        auto *port = ift->findInterfaceByName("eth1");
        auto *table = dynamic_cast<InterfaceTable *>(ift.get());
        if (!port || !table || ift->findInterfaceById(port->getInterfaceId()) != port ||
                ift->getHostModule() != host || port->getInterfaceTable() != ift.get())
            throw cRuntimeError("Carrier probe interface ownership mismatch");
        if (port->hasCarrier() != expectedCarrier || !port->isUp())
            throw cRuntimeError("Carrier probe expected carrier=%d, observed carrier=%d and isUp=%d",
                                expectedCarrier, port->hasCarrier(), port->isUp());
        Ospfv2Interface *interface = nullptr;
        for (const auto& areaId : ospfRouter->getAreaIds()) {
            auto *area = ospfRouter->getAreaByID(areaId);
            for (int i = 0; i < area->getInterfaceCount(); ++i) {
                auto *candidate = area->_getInterface(i);
                if (candidate->getIfIndex() == port->getInterfaceId() &&
                        candidate->getType() == Ospfv2Interface::POINTTOPOINT) {
                    if (interface)
                        throw cRuntimeError("Carrier probe found ambiguous OSPF interfaces");
                    interface = candidate;
                }
            }
        }
        if (!interface || (expectedCarrier ? Ospfv2Interface::POINTTOPOINT_STATE :
                           Ospfv2Interface::DOWN_STATE) != interface->getState())
            throw cRuntimeError("Carrier probe expected a settled OSPF interface");

        const auto listeners = host->getLocalSignalListeners(interfaceStateChangedSignal);
        if (std::count(listeners.begin(), listeners.end(), static_cast<cListener *>(this)) != 1)
            throw cRuntimeError("Carrier probe OSPF recipient is not subscribed");
        if (!mode || (std::strcmp(mode, "inject") && std::strcmp(mode, "control")))
            throw cRuntimeError("Carrier probe mode is missing or invalid");
        NetworkInterfaceChangeDetails details(port, NetworkInterface::F_CARRIER);
        Delivery delivery{this, table, &details};
        writeSnapshot("before", this, port, interface, rt.get());
        pending = &delivery;
        try {
            if (std::strcmp(mode, "inject") == 0) {
                // Same source, signal and details as InterfaceTable::interfaceChanged().
                table->emit(interfaceStateChangedSignal, &details);
            }
            else
                port->setCarrier(expectedCarrier);
        }
        catch (...) {
            pending = nullptr;
            throw;
        }
        pending = nullptr;
        if (delivery.count != (std::strcmp(mode, "inject") == 0 ? 1u : 0u))
            throw cRuntimeError("Carrier probe notification delivery count differed");
        writeSnapshot("after", this, port, interface, rt.get());
        return;
    }
    // Some profiles create the router during lifecycle start, before the first
    // OSPF timer. Arm once when the target has a router, regardless of that path.
    static bool armed = false;
    delegate(this, msg);
    if (mode && !armed && ospfRouter && std::strcmp(host->getName(), "Transit") == 0) {
        armed = true;
        struct Slot { const char *time; bool carrier; };
        for (const auto& slot : {Slot{"42.25", true}, Slot{"43.25", true}, Slot{"49.25", false},
                Slot{"52.25", false}, Slot{"60.25", false}, Slot{"105.25", true},
                Slot{"106.25", true}, Slot{"113.25", false}, Slot{"114.25", false},
                Slot{"146.25", true}, Slot{"151.25", true}})
            scheduleAt(SimTime::parse(slot.time), new Probe(slot.carrier));
    }
}

void Ospfv2::receiveSignal(cComponent *source, simsignal_t id, cObject *object, cObject *details)
{
    using Listener = void (*)(Ospfv2 *, cComponent *, simsignal_t, cObject *, cObject *);
    static auto delegate = original<Listener>(
        "_ZN4inet6ospfv26Ospfv213receiveSignalEPN7omnetpp10cComponentEiPNS2_7cObjectES6_");
    if (pending && id == interfaceStateChangedSignal) {
        auto *change = dynamic_cast<NetworkInterfaceChangeDetails *>(object);
        if (this != pending->recipient || source != pending->source || change != pending->details ||
                change->getFieldId() != NetworkInterface::F_CARRIER)
            throw cRuntimeError("Carrier probe reached the wrong OSPF signal recipient");
        delegate(this, source, id, object, details);
        ++pending->count;
        std::cout << prefix("received", this, change->getNetworkInterface()).str() << std::endl;
        return;
    }
    delegate(this, source, id, object, details);
}

void Router::rebuildRoutingTable()
{
    static auto delegate = original<void (*)(Router *)>(
        "_ZN4inet6ospfv26Router19rebuildRoutingTableEv");
    ++spfCalls;
    delegate(this);
}

RouterLsa *Ospfv2Area::originateRouterLSA()
{
    static auto delegate = original<RouterLsa *(*)(Ospfv2Area *)>(
        "_ZN4inet6ospfv210Ospfv2Area18originateRouterLSAEv");
    ++routerLsas;
    return delegate(this);
}

NetworkLsa *Ospfv2Area::originateNetworkLSA(const Ospfv2Interface *interface)
{
    static auto delegate = original<NetworkLsa *(*)(Ospfv2Area *, const Ospfv2Interface *)>(
        "_ZN4inet6ospfv210Ospfv2Area19originateNetworkLSAEPKNS0_15Ospfv2InterfaceE");
    ++networkLsas;
    return delegate(this, interface);
}

void Ospfv2Interface::processEvent(Ospfv2InterfaceEventType event)
{
    static auto delegate = original<void (*)(Ospfv2Interface *, Ospfv2InterfaceEventType)>(
        "_ZN4inet6ospfv215Ospfv2Interface12processEventENS1_24Ospfv2InterfaceEventTypeE");
    if (event == INTERFACE_UP)
        ++interfaceUps;
    delegate(this, event);
}

} // namespace inet::ospfv2

namespace inet {

class Ipv4NetmaskProbe : public cSimpleModule, public cListener
{
    const NetworkInterface *observed = nullptr;
    int removals = 0;
    int multicastAdds = 0;
    int multicastRemovals = 0;

  protected:
    void receiveSignal(cComponent *, simsignal_t signal, cObject *value, cObject *) override
    {
        if (signal == mrouteAddedSignal) {
            ++multicastAdds;
            return;
        }
        if (signal == mrouteDeletedSignal) {
            ++multicastRemovals;
            return;
        }
        const auto *route = check_and_cast<const Ipv4Route *>(value);
        if (route->getSourceType() == IRoute::IFACENETMASK && route->getInterface() == observed)
            ++removals;
    }

    void initialize() override { scheduleAt(1, new cMessage("netmask-transitions")); }

    void handleMessage(cMessage *msg) override
    {
        delete msg;
        auto *node = getParentModule()->getSubmodule("subject");
        auto *ift = check_and_cast<InterfaceTable *>(node->getSubmodule("interfaceTable"));
        auto *table = check_and_cast<Ipv4RoutingTable *>(node->getSubmodule("ipv4")->getSubmodule("routingTable"));
        auto *first = ift->findInterfaceByName("eth0");
        auto *second = ift->findInterfaceByName("eth1");
        if (!first || !second)
            throw cRuntimeError("IPv4 netmask probe: missing Ethernet interfaces");
        const Ipv4Address destination("192.0.2.77");
        const Ipv4Address mask("255.255.255.0");
        auto connected = [&](const NetworkInterface *port) -> const Ipv4Route * {
            for (int i = 0; i < table->getNumRoutes(); ++i) {
                auto *route = table->getRoute(i);
                if (route->getSourceType() == IRoute::IFACENETMASK && route->getInterface() == port)
                    return route;
            }
            return nullptr;
        };
        auto expect = [&](const char *name, const NetworkInterface *preferred) {
            auto *route = table->findBestMatchingRoute(destination);
            if ((route ? route->getInterface() : nullptr) != preferred)
                throw cRuntimeError("IPv4 netmask probe: unexpected best route after %s", name);
            std::cout << "SIM_IPV4_NETMASK_V1 " << name << ' '
                      << (preferred ? preferred->getInterfaceName() : "none") << std::endl;
        };

        auto *firstData = first->getProtocolDataForUpdate<Ipv4InterfaceData>();
        auto *secondData = second->getProtocolDataForUpdate<Ipv4InterfaceData>();
        firstData->setIPAddress(Ipv4Address("192.0.2.1"));
        firstData->setMetric(1);
        firstData->setNetmask(mask);
        secondData->setIPAddress(Ipv4Address("192.0.2.2"));
        secondData->setMetric(1);
        secondData->setNetmask(mask);
        expect("initial", first);
        const auto *retained = connected(second);
        if (!retained)
            throw cRuntimeError("IPv4 netmask probe: second route never installed");

        observed = second;
        table->subscribe(routeDeletedSignal, this);
        first->setCarrier(false);
        expect("carrier-down", second);
        first->setCarrier(true);
        expect("carrier-up", first);
        first->setState(NetworkInterface::DOWN);
        expect("admin-down", second);
        first->setState(NetworkInterface::UP);
        expect("admin-up-without-carrier", second);
        first->setCarrier(true);
        expect("admin-up-with-carrier", first);
        firstData->setNetmask(Ipv4Address::ALLONES_ADDRESS);
        if (connected(first))
            throw cRuntimeError("IPv4 netmask probe: /32 retained an interface netmask route");
        expect("host-mask", second);
        firstData->setNetmask(mask);
        expect("subnet-mask", first);
        firstData->setMetric(2);
        expect("metric-higher", second);
        firstData->setMetric(1);
        expect("metric-equal", first);

        NetworkInterfaceChangeDetails unchanged(first, NetworkInterface::F_CARRIER);
        const int multicastRoutesBefore = table->getNumMulticastRoutes();
        if (multicastRoutesBefore == 0)
            throw cRuntimeError("IPv4 configurator probe: expected a configured multicast route");
        table->subscribe(mrouteAddedSignal, this);
        table->subscribe(mrouteDeletedSignal, this);
        const int multicastAddsBefore = multicastAdds;
        const int multicastRemovalsBefore = multicastRemovals;
        ift->emit(interfaceStateChangedSignal, &unchanged);
        const int multicastAddsDuring = multicastAdds - multicastAddsBefore;
        const int multicastRemovalsDuring = multicastRemovals - multicastRemovalsBefore;
        if (multicastAddsDuring != 0 || multicastRemovalsDuring != 0 ||
                table->getNumMulticastRoutes() != multicastRoutesBefore)
            throw cRuntimeError("IPv4 configurator probe: same-state UP reconfigured the multicast route table");
        std::cout << "SIM_IPV4_NETMASK_V1 same-carrier-mroute-events "
                  << multicastRemovalsDuring << ' ' << multicastAddsDuring << std::endl;
        table->unsubscribe(mrouteAddedSignal, this);
        table->unsubscribe(mrouteDeletedSignal, this);
        expect("same-carrier", first);
        auto *manual = check_and_cast<Ipv4Route *>(table->createRoute());
        manual->setSourceType(IRoute::MANUAL);
        manual->setDestination(Ipv4Address("192.0.2.0"));
        manual->setNetmask(mask);
        manual->setMetric(1);
        manual->setInterface(second);
        table->addRoute(manual);
        first->setCarrier(false);
        first->setCarrier(true);
        if (table->findBestMatchingRoute(destination) != manual)
            throw cRuntimeError("IPv4 netmask probe: connected route displaced the upstream manual tie");
        expect("manual-after-return", second);
        table->unsubscribe(routeDeletedSignal, this);
        std::cout << "SIM_IPV4_NETMASK_V1 unaffected-removals " << removals << std::endl;
        if (removals == 0 && connected(second) != retained)
            throw cRuntimeError("IPv4 netmask probe: unaffected route identity changed silently");
    }
};

Define_Module(Ipv4NetmaskProbe);

} // namespace inet
