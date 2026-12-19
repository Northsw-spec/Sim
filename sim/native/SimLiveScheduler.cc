#include <omnetpp.h>
#include "inet/networklayer/common/NetworkInterface.h"
#include "inet/networklayer/contract/IInterfaceTable.h"
#include "inet/networklayer/ipv4/Ipv4InterfaceData.h"
#include "inet/networklayer/ipv4/Ipv4RoutingTable.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <thread>

using namespace omnetpp;
using namespace std::chrono_literals;

namespace {
std::string field(std::string value)
{
    value.resize(std::min<size_t>(value.size(), 240));
    for (char& ch : value)
        if (static_cast<unsigned char>(ch) < 32 || static_cast<unsigned char>(ch) > 126)
            ch = '?';
    return value;
}
}

// Cmdenv alone owns cSimulation and calls executeEvent(). This scheduler
// grants at most one dequeue for Step and publishes its acknowledgement
// only after Cmdenv calls us again or reaches the run-end callback.
class SimLiveScheduler : public cSequentialScheduler
{
    std::filesystem::path channel;
    unsigned long sequence = 0;
    std::string action = "start";
    bool started = false;
    bool paused = true;
    bool stepInFlight = false;
    bool stopping = false;

    // Called only by Cmdenv, after initialization or between events.
    std::string network()
    {
        std::istringstream names(std::getenv("SIM_LIVE_NODES"));
        std::ostringstream data;
        auto *root = sim->getSystemModule();
        int remaining = 128;
        std::string name;
        while (names >> name) {
            auto *node = root->getSubmodule(name.c_str());
            auto *ip = node ? node->getSubmodule("ipv4") : nullptr;
            auto *rt = ip ? dynamic_cast<inet::Ipv4RoutingTable *>(ip->getSubmodule("routingTable")) : nullptr;
            auto *table = node ? dynamic_cast<inet::IInterfaceTable *>(node->getSubmodule("interfaceTable")) : nullptr;
            if (!table || !rt || table->getNumInterfaces() > remaining ||
                rt->getNumRoutes() > remaining - table->getNumInterfaces())
                return "UNSUPPORTED";
            remaining -= table->getNumInterfaces() + rt->getNumRoutes();
            data << "|N," << node->getFullPath() << ',' << node->getNedTypeName()
                 << ',' << table->getNumInterfaces() << ',' << rt->getNumRoutes();
            for (int i = 0; i < table->getNumInterfaces(); ++i) {
                auto *nic = table->getInterface(i);
                auto *v4 = nic->findProtocolData<inet::Ipv4InterfaceData>();
                int id = nic->getNodeOutputGateId();
                auto *gate = id < 0 ? nullptr : node->gate(id);
                data << "|I," << nic->getInterfaceId() << ',' << nic->getInterfaceName()
                     << ',' << static_cast<cModule *>(nic)->getFullPath() << ',' << (gate ? gate->getBaseName() : "-")
                     << ',' << (gate ? gate->getIndex() : -1)
                     << ',' << int(nic->getState()) << ',' << nic->hasCarrier()
                     << ',' << (v4 ? v4->getIPAddress().str(false) : "-")
                     << ',' << (v4 ? v4->getNetmask().str(false) : "-")
                     << ',' << nic->getMacAddress().str();
            }
            for (int i = 0; i < rt->getNumRoutes(); ++i) {
                auto *route = rt->getRoute(i);
                if (!route->getInterface())
                    return "UNSUPPORTED";
                data << "|R," << route->getDestination().str(false) << ',' << route->getPrefixLength()
                     << ',' << route->getGateway().str(false) << ',' << route->getInterface()->getInterfaceId()
                     << ',' << route->getSourceTypeAbbreviation() << ',' << route->getMetric();
            }
        }
        return data.tellp() > 0 && data.tellp() <= 30000 ? data.str() : "UNSUPPORTED";
    }

    void publish(const char *state, cEvent *next = nullptr)
    {
        const auto *message = dynamic_cast<const cMessage *>(next);
        const auto *module = message ? message->getArrivalModule() : nullptr;
        std::ostringstream line;
        line << sequence << '\t' << action << '\t' << state << '\t'
             << sim->getEventNumber() << '\t' << sim->getSimTime().str() << '\t'
             << field(next ? next->getName() : "") << '\t'
             << field(module ? module->getFullPath() : "") << '\t'
             << (next ? next->getArrivalTime().str() : "") << '\t'
             << std::getenv("SIM_LIVE_BINDING") << '\t'
             << (std::string(state) == "PAUSED" ? network() : "-") << '\n';
        {
            std::ofstream journal(channel / "native-control.tsv", std::ios::app);
            journal << line.str();
            journal.close();
            if (!journal)
                throw cRuntimeError("Sim live control journal unavailable");
        }
        const auto temp = channel / "snapshot.tmp";
        std::ofstream snapshot(temp);
        snapshot << line.str();
        snapshot.close();
        if (!snapshot || std::rename(temp.c_str(), (channel / "snapshot").c_str()) != 0)
            throw cRuntimeError("Sim live control snapshot unavailable");
    }

    cEvent *nextObservation()
    {
        auto *next = guessNextEvent();
        return next && !next->isStale() ? next : nullptr;
    }

  protected:
    void lifecycleEvent(SimulationLifecycleEventType type, cObject *details) override
    {
        cSequentialScheduler::lifecycleEvent(type, details);
        if (!channel.empty()) {
            if (type == LF_ON_SIMULATION_SUCCESS)
                publish(stopping ? "CANCELLED" : "COMPLETED");
            if (type == LF_ON_SIMULATION_ERROR) {
                try {
                    publish("FAILED");
                }
                catch (...) {
                    // Preserve the engine's original failure if the channel is gone.
                }
            }
        }
    }

  public:
    void startRun() override
    {
        const char *path = std::getenv("SIM_LIVE_CHANNEL");
        if (!std::getenv("SIM_LIVE_BINDING") || !std::getenv("SIM_LIVE_NODES") || !path || !std::filesystem::is_directory(path))
            throw cRuntimeError("Sim live control channel unavailable");
        channel = path;
        publish("INITIALIZING");
    }

    cEvent *takeNextEvent() override
    {
        if (stepInFlight || !started) {
            started = true;
            stepInFlight = false;
            publish("PAUSED", nextObservation());
        }
        do {
            if (!std::filesystem::is_directory(channel))
                throw cRuntimeError("Sim live control channel lost");
            std::ifstream request(channel / "command");
            unsigned long number;
            std::string verb, extra;
            if (request >> number >> verb && !(request >> extra) && number == sequence + 1) {
                sequence = number;
                action = verb;
                if (verb == "stop") {
                    stopping = true;
                    publish("STOPPING", nextObservation());
                    throw cTerminationException("Sim live stop at event boundary");
                }
                if (verb == "step" && paused) {
                    stepInFlight = true;
                    return cSequentialScheduler::takeNextEvent();
                }
                if (verb == "pause" && !paused)
                    paused = true;
                else if (verb == "resume" && paused)
                    paused = false;
                else if (verb != "inspect")
                    throw cRuntimeError("Invalid Sim live command at event boundary");
                publish(paused ? "PAUSED" : "RUNNING", nextObservation());
            }
            // Bound wall-clock pace for interactive use and avoid spinning
            // while paused. The normal batch scheduler has no pacing.
            std::this_thread::sleep_for(paused ? 10ms : 2ms);
        } while (paused);
        return cSequentialScheduler::takeNextEvent();
    }

};

Register_Class(SimLiveScheduler);
