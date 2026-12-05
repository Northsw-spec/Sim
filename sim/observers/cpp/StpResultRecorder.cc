// SPDX-License-Identifier: MIT

#include <algorithm>
#include <functional>
#include <map>
#include <set>
#include <tuple>
#include <utility>
#include <vector>

#include <omnetpp.h>

#include "inet/common/Topology.h"
#include "inet/linklayer/ieee8021d/common/Ieee8021dInterfaceData.h"
#include "inet/networklayer/common/InterfaceTable.h"
#include "inet/networklayer/common/NetworkInterface.h"
#include "inet/networklayer/contract/IInterfaceTable.h"

namespace sim::observers {

using namespace omnetpp;
using namespace inet;

class StpResultRecorder : public cSimpleModule
{
  private:
    enum class PortObservation { FORWARDING, BLOCKED, NOT_STP, UNKNOWN };
    cMessage *sampleTimer = nullptr;

    static NetworkInterface *findInterface(cGate *gate)
    {
        cModule *module = gate->getOwnerModule();
        auto *table = dynamic_cast<IInterfaceTable *>(module->getSubmodule("interfaceTable"));
        if (table == nullptr)
            return nullptr;
        NetworkInterface *interface = table->findInterfaceByNodeOutputGateId(gate->getId());
        if (interface == nullptr)
            interface = table->findInterfaceByNodeInputGateId(gate->getId());
        return interface;
    }

    static PortObservation observePort(cGate *gate)
    {
        NetworkInterface *interface = findInterface(gate);
        if (interface == nullptr)
            return PortObservation::UNKNOWN;
        const auto *portData = interface->findProtocolData<Ieee8021dInterfaceData>();
        if (portData == nullptr)
            return PortObservation::NOT_STP;
        switch (portData->getState()) {
            case Ieee8021dInterfaceData::FORWARDING: return PortObservation::FORWARDING;
            case Ieee8021dInterfaceData::LEARNING:
            case Ieee8021dInterfaceData::DISCARDING:
            case Ieee8021dInterfaceData::BLOCKING:
            case Ieee8021dInterfaceData::LISTENING: return PortObservation::BLOCKED;
            default: return PortObservation::UNKNOWN;
        }
    }

    void sample()
    {
        Topology topology;
        topology.extractFromNetwork(Topology::selectTopologyNode);
        const int nodeCount = topology.getNumNodes();
        std::map<cModule *, int> nodeIndex;
        for (int i = 0; i < nodeCount; ++i)
            nodeIndex[topology.getNode(i)->getModule()] = i;

        int portCount = 0;
        int forwardingPorts = 0;
        int learningPorts = 0;
        int discardingPorts = 0;
        bool observationComplete = true;
        for (const auto& entry : nodeIndex) {
            cModule *module = entry.first;
            auto *table = dynamic_cast<IInterfaceTable *>(module->getSubmodule("interfaceTable"));
            if (table == nullptr)
                continue;
            for (int i = 0; i < table->getNumInterfaces(); ++i) {
                const NetworkInterface *interface = table->getInterface(i);
                const auto *portData = interface->findProtocolData<Ieee8021dInterfaceData>();
                if (portData == nullptr)
                    continue;
                ++portCount;
                switch (portData->getState()) {
                    case Ieee8021dInterfaceData::FORWARDING: ++forwardingPorts; break;
                    case Ieee8021dInterfaceData::LEARNING: ++learningPorts; break;
                    case Ieee8021dInterfaceData::DISCARDING:
                    case Ieee8021dInterfaceData::BLOCKING:
                    case Ieee8021dInterfaceData::LISTENING: ++discardingPorts; break;
                    default: observationComplete = false; break;
                }
                const int gateId = interface->getNodeOutputGateId();
                const cGate *portGate = module->gate(gateId);
                const std::string scalarPrefix = "stpPort_" + std::string(module->getName()) + "_" + std::to_string(portGate->getIndex());
                recordScalar((scalarPrefix + "_state").c_str(), static_cast<int>(portData->getState()));
                recordScalar((scalarPrefix + "_role").c_str(), static_cast<int>(portData->getRole()));
            }
        }

        std::vector<std::vector<std::pair<int, int>>> adjacency(nodeCount);
        std::set<std::tuple<int, int, int, int>> seenLinks;
        int activeLinkCount = 0;
        for (int i = 0; i < nodeCount; ++i) {
            Topology::Node *node = topology.getNode(i);
            for (int j = 0; j < node->getNumOutLinks(); ++j) {
                Topology::Link *link = node->getLinkOut(j);
                const auto remote = nodeIndex.find(link->getLinkOutRemoteNode()->getModule());
                if (remote == nodeIndex.end() || remote->second == i)
                    continue;
                cGate *localGate = link->getLinkOutLocalGate();
                cGate *remoteGate = link->getLinkOutRemoteGate();
                NetworkInterface *localInterface = findInterface(localGate);
                NetworkInterface *remoteInterface = findInterface(remoteGate);
                const int localPort = localInterface ? localInterface->getInterfaceId() : localGate->getIndex();
                const int remotePort = remoteInterface ? remoteInterface->getInterfaceId() : remoteGate->getIndex();
                auto direct = std::make_tuple(i, localPort, remote->second, remotePort);
                auto reverse = std::make_tuple(remote->second, remotePort, i, localPort);
                const auto canonical = std::min(direct, reverse);
                if (!seenLinks.insert(canonical).second)
                    continue;
                const PortObservation localState = observePort(localGate);
                const PortObservation remoteState = observePort(remoteGate);
                if (localState == PortObservation::UNKNOWN || localState == PortObservation::NOT_STP ||
                    remoteState == PortObservation::UNKNOWN || remoteState == PortObservation::NOT_STP) {
                    observationComplete = false;
                    continue;
                }
                if (localState != PortObservation::FORWARDING || remoteState != PortObservation::FORWARDING)
                    continue;
                const int edgeId = activeLinkCount++;
                adjacency[i].emplace_back(remote->second, edgeId);
                adjacency[remote->second].emplace_back(i, edgeId);
            }
        }

        std::vector<bool> visited(nodeCount, false);
        int visitedCount = 0;
        bool loopFree = true;
        std::function<void(int, int)> visit = [&](int current, int parentEdge) {
            visited[current] = true;
            ++visitedCount;
            for (const auto& [neighbor, edgeId] : adjacency[current]) {
                if (edgeId == parentEdge)
                    continue;
                if (visited[neighbor]) {
                    loopFree = false;
                    continue;
                }
                visit(neighbor, edgeId);
            }
        };
        if (nodeCount > 0)
            visit(0, -1);
        const bool connected = nodeCount > 0 && visitedCount == nodeCount;
        const bool tree = loopFree && connected;

        recordScalar("stpNodeCount", nodeCount);
        recordScalar("stpPortCount", portCount);
        recordScalar("stpForwardingPorts", forwardingPorts);
        recordScalar("stpLearningPorts", learningPorts);
        recordScalar("stpDiscardingPorts", discardingPorts);
        recordScalar("stpObservationComplete", observationComplete ? 1 : 0);
        if (observationComplete) {
            recordScalar("stpForwardingLinkCount", activeLinkCount);
            recordScalar("stpLoopFree", loopFree ? 1 : 0);
            recordScalar("stpConnected", connected ? 1 : 0);
            recordScalar("stpTree", tree ? 1 : 0);
            EV_INFO << "STP forwarding-state graph: nodes=" << nodeCount << " forwardingPorts=" << forwardingPorts
                    << " discardingPorts=" << discardingPorts << " forwardingLinks=" << activeLinkCount
                    << " loopFree=" << loopFree << " connected=" << connected << endl;
        }
        else
            EV_WARN << "STP forwarding-state graph is incomplete; unknown or non-STP interfaces were not treated as forwarding" << endl;
    }

  protected:
    void initialize() override
    {
        sampleTimer = new cMessage("sampleStpState");
        const simtime_t delay = par("checkTime");
        if (delay <= SIMTIME_ZERO)
            throw cRuntimeError("checkTime must be greater than zero");
        scheduleAt(simTime() + delay, sampleTimer);
    }

    void handleMessage(cMessage *message) override
    {
        if (message != sampleTimer)
            throw cRuntimeError("unexpected message in STP result recorder");
        sample();
        cancelAndDelete(sampleTimer);
        sampleTimer = nullptr;
    }

    void finish() override
    {
        cancelAndDelete(sampleTimer);
        sampleTimer = nullptr;
    }
};

Define_Module(sim::observers::StpResultRecorder);

} // namespace sim::observers
