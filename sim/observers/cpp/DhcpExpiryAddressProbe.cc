// LGPL-3.0-or-later: passive ORIGINAL native IPv4InterfaceData witness.
// Measures two distinct StandardHost eth0 interfaces before lease, at t=1s,
// after 30s client lease expiry (t=30.5s), and after a second host asks at 31s.
// The source must NEVER set a client address itself.
#include <cstring>
#include <string>
#include <omnetpp.h>
#include "inet/common/InitStages.h"
#include "inet/networklayer/common/NetworkInterface.h"
#include "inet/networklayer/contract/IInterfaceTable.h"
#include "inet/networklayer/ipv4/Ipv4InterfaceData.h"

using namespace omnetpp;

class DhcpExpiryAddressProbe final : public cSimpleModule {
  private:
    void observe(const char *phase, const char *node) {
        auto *network = getParentModule();
        if (!network)
            throw cRuntimeError("expiry observer has no parent network");
        auto *host = network->getSubmodule(node);
        if (!host)
            throw cRuntimeError("expiry observer missing native host");
        auto *table = dynamic_cast<inet::IInterfaceTable *>(
            host->getSubmodule("interfaceTable"));
        if (!table)
            throw cRuntimeError("expiry observer missing native interface table");
        auto *eth0 = table->findInterfaceByName("eth0");
        if (!eth0)
            throw cRuntimeError("expiry observer missing eth0");
        const auto *ipv4 = eth0->findProtocolData<inet::Ipv4InterfaceData>();
        if (!ipv4)
            throw cRuntimeError("expiry observer missing native IPv4InterfaceData");
        const auto address = ipv4->getIPAddress();
        const auto mask = ipv4->getNetmask();
        const std::string prefix = std::string("dhcpExpiry.") + phase + "." + node;
        recordScalar((prefix + ".unassigned").c_str(),
                     address.isUnspecified() ? 1 : 0);
        recordScalar((prefix + ".address").c_str(),
                     static_cast<double>(address.getInt()));
        recordScalar((prefix + ".netmask").c_str(),
                     static_cast<double>(mask.getInt()));
        EV_INFO << "DHCP_EXPIRY_NATIVE_IPV4 " << phase << " "
                << node << ".eth0=" << address << "/" << mask
                << " at=" << simTime() << endl;
    }

    void phase(const char *label) {
        observe(label, "client");
        observe(label, "challenger");
    }

  protected:
    int numInitStages() const override {
        return inet::InitStageRegistry::getInstance().getNumInitStages();
    }

    void initialize(int stage) override {
        if (stage == inet::INITSTAGE_LAST) {
            phase("before");
            scheduleAt(SimTime(1, SIMTIME_S), new cMessage("owner-bound"));
            scheduleAt(SimTime(30500, SIMTIME_MS), new cMessage("owner-expired"));
            scheduleAt(SimTime(32500, SIMTIME_MS), new cMessage("after-reclaim"));
        }
    }

    void handleMessage(cMessage *msg) override {
        const char *event = msg->getName();
        if (strcmp(event, "owner-bound") == 0)
            phase("ownerBound");
        else if (strcmp(event, "owner-expired") == 0)
            phase("expired");
        else if (strcmp(event, "after-reclaim") == 0)
            phase("after");
        else
            throw cRuntimeError("expiry observer got unexpected event");
        delete msg;
    }
};

Define_Module(DhcpExpiryAddressProbe);
