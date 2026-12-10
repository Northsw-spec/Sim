// Passive snapshots of TWO independently instantiated INET StandardHosts.
// Record actual IPv4InterfaceData: never infer addresses from DHCP logs.
#include <omnetpp.h>
#include <cstring>
#include <string>
#include "inet/common/InitStages.h"
#include "inet/networklayer/common/NetworkInterface.h"
#include "inet/networklayer/contract/IInterfaceTable.h"
#include "inet/networklayer/ipv4/Ipv4InterfaceData.h"

using namespace omnetpp;

class DhcpTwoHostAddressProbe final : public cSimpleModule {
  private:
    void snapshot(const char *phase, const char *nodeName) {
        cModule *network = getParentModule();
        if (network == nullptr)
            throw cRuntimeError("two-host research lacks network");
        cModule *host = network->getSubmodule(nodeName);
        if (host == nullptr || host->getSubmodule("interfaceTable") == nullptr)
            throw cRuntimeError("two-host research lacks independent node interface table");
        auto *table = dynamic_cast<inet::IInterfaceTable *>(
            host->getSubmodule("interfaceTable"));
        if (table == nullptr)
            throw cRuntimeError("two-host research lacks native interface table");
        auto *interface = table->findInterfaceByName("eth0");
        if (interface == nullptr)
            throw cRuntimeError("two-host research missing physical eth0");
        const auto *ipv4 = interface->findProtocolData<inet::Ipv4InterfaceData>();
        if (ipv4 == nullptr)
            throw cRuntimeError("two-host research missing native IPv4InterfaceData");
        const auto address = ipv4->getIPAddress();
        const auto netmask = ipv4->getNetmask();
        const std::string prefix = std::string("dhcpTwoHost.") + phase + "." + nodeName;
        recordScalar((prefix + ".unassigned").c_str(),
                     address.isUnspecified() ? 1 : 0);
        recordScalar((prefix + ".address").c_str(),
                     static_cast<double>(address.getInt()));
        recordScalar((prefix + ".netmask").c_str(),
                     static_cast<double>(netmask.getInt()));
        EV_INFO << "DHCP_TWO_PHYSICAL_HOSTS_IPV4_NATIVE "
                << phase << " " << nodeName << ".eth0="
                << address << "/" << netmask
                << " at=" << simTime() << endl;
    }

    void phase(const char *name) {
        snapshot(name, "client");
        snapshot(name, "challenger");
    }

  protected:
    int numInitStages() const override {
        return inet::InitStageRegistry::getInstance().getNumInitStages();
    }

    void initialize(int stage) override {
        if (stage == inet::INITSTAGE_LAST) {
            phase("before");
            scheduleAt(SimTime(1, SIMTIME_S),
                       new cMessage("owner-bound"));
            scheduleAt(SimTime(2500, SIMTIME_MS),
                       new cMessage("after-challenger"));
        }
    }

    void handleMessage(cMessage *msg) override {
        if (strcmp(msg->getName(), "owner-bound") == 0)
            phase("ownerBound");
        else if (strcmp(msg->getName(), "after-challenger") == 0)
            phase("after");
        else
            throw cRuntimeError("two-host probe received unrecognized message");
        delete msg;
    }
};

Define_Module(DhcpTwoHostAddressProbe);
