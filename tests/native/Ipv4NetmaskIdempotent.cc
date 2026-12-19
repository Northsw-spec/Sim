// Test-only, version-bound IPv4 netmask route delta-update candidate.
// This exports ONLY the virtual INET 4.7.0 method, not Define_Module().
#include <algorithm>
#include <memory>
#include <vector>

#include "inet/common/INETUtils.h"
#include "inet/common/PatternMatcher.h"
#include "inet/networklayer/contract/IInterfaceTable.h"
#include "inet/networklayer/ipv4/Ipv4InterfaceData.h"
#include "inet/networklayer/ipv4/Ipv4Route.h"
#include "inet/networklayer/ipv4/Ipv4RoutingTable.h"

namespace inet {

using namespace utils;

void Ipv4RoutingTable::updateNetmaskRoutes()
{
    PatternMatcher interfaceNameMatcher(netmaskRoutes, false, true, true);
    std::vector<std::unique_ptr<Ipv4Route>> wanted;
    // Construct the exact route attributes of the pinned upstream implementation.
    for (int i = 0; i < ift->getNumInterfaces(); ++i) {
        NetworkInterface *ie = ift->getInterface(i);
        if (!ie->isUp() || !ie->hasCarrier() || !interfaceNameMatcher.matches(ie->getFullName()))
            continue;
        auto ipv4Data = ie->findProtocolData<Ipv4InterfaceData>();
        if (!ipv4Data || ipv4Data->getNetmask() == Ipv4Address::ALLONES_ADDRESS)
            continue;
        std::unique_ptr<Ipv4Route> route(createNewRoute());
        route->setSourceType(IRoute::IFACENETMASK);
        route->setSource(ie);
        route->setDestination(ipv4Data->getIPAddress().doAnd(ipv4Data->getNetmask()));
        route->setNetmask(ipv4Data->getNetmask());
        route->setGateway(Ipv4Address());
        route->setAdminDist(Ipv4Route::dDirectlyConnected);
        route->setMetric(ipv4Data->getMetric());
        route->setInterface(ie);
        wanted.push_back(std::move(route));
    }

    auto equivalent = [](const Ipv4Route *left, const Ipv4Route *right) {
        return left->getSourceType() == right->getSourceType()
            && left->getSource() == right->getSource()
            && left->getDestination() == right->getDestination()
            && left->getNetmask() == right->getNetmask()
            && left->getGateway() == right->getGateway()
            && left->getAdminDist() == right->getAdminDist()
            && left->getMetric() == right->getMetric()
            && left->getInterface() == right->getInterface();
    };

    bool removedRoute = false;
    for (size_t i = 0; i < routes.size();) {
        Ipv4Route *existing = routes[i];
        if (existing->getSourceType() != IRoute::IFACENETMASK) {
            ++i;
            continue;
        }
        auto match = std::find_if(wanted.begin(), wanted.end(),
                                  [&](const std::unique_ptr<Ipv4Route>& candidate) {
                                      return equivalent(existing, candidate.get());
                                  });
        if (match != wanted.end()) {
            // Keep the original route pointer and DO NOT emit spurious -R/+R.
            wanted.erase(match);
            ++i;
            continue;
        }
        routes.erase(routes.begin() + i);
        removedRoute = true;
        invalidateCache();
        ASSERT(existing->getRoutingTable() == this);
        std::unique_ptr<Ipv4Route> removed(existing);
        emit(routeDeletedSignal, removed.get());
    }
    if (!removedRoute && wanted.empty())
        return;

    // Upstream inserts connected routes after existing equal-priority routes,
    // in the ascending interface-ID order of the pinned InterfaceTable.
    const auto upstreamOrder = [&](const Ipv4Route *left, const Ipv4Route *right) {
        if (routeLessThan(left, right))
            return true;
        if (routeLessThan(right, left))
            return false;
        const bool leftConnected = left->getSourceType() == IRoute::IFACENETMASK;
        const bool rightConnected = right->getSourceType() == IRoute::IFACENETMASK;
        if (leftConnected != rightConnected)
            return rightConnected;
        return leftConnected
            && left->getInterface()->getInterfaceId() < right->getInterface()->getInterfaceId();
    };
    std::stable_sort(routes.begin(), routes.end(), upstreamOrder);
    invalidateCache();
    for (auto& pending : wanted) {
        Ipv4Route *route = pending.get();
        auto pos = std::upper_bound(routes.begin(), routes.end(), route, upstreamOrder);
        routes.insert(pos, route);
        route->setRoutingTable(this);
        pending.release();
        invalidateCache();
        emit(routeAddedSignal, route);
    }
}

} // namespace inet
