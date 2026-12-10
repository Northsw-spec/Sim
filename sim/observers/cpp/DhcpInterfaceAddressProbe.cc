// Research-only OMNeT++/INET 4.7.0 witness of actual IPv4 interface state.
// It does not configure, mutate or authorize a product-level DHCP binding.
#include <omnetpp.h>
#include <cstring>
#include <string>
#include "inet/common/InitStages.h"
#include "inet/networklayer/common/NetworkInterface.h"
#include "inet/networklayer/contract/IInterfaceTable.h"
#include "inet/networklayer/ipv4/Ipv4InterfaceData.h"

using namespace omnetpp;

class DhcpInterfaceAddressProbe final : public cSimpleModule {
  private:
    void snapshot(const char *phase) {
        cModule *network = getParentModule();
        if (network == nullptr)
            throw cRuntimeError("DHCP probe missing network");
        cModule *client = network->getSubmodule("client");
        if (client == nullptr)
            throw cRuntimeError("DHCP probe missing client");
        cModule *tableModule = client->getSubmodule("interfaceTable");
        auto *table = dynamic_cast<inet::IInterfaceTable *>(tableModule);
        if (table == nullptr)
            throw cRuntimeError("DHCP probe cannot read native interface table");
        inet::NetworkInterface *interface = table->findInterfaceByName("eth0");
        if (interface == nullptr)
            throw cRuntimeError("DHCP probe missing real eth0");
        const auto *ipv4 = interface->findProtocolData<inet::Ipv4InterfaceData>();
        if (ipv4 == nullptr)
            throw cRuntimeError("DHCP probe found no native IPv4 protocol data");
        const auto address = ipv4->getIPAddress();
        const auto mask = ipv4->getNetmask();
        const bool unspecified = address.isUnspecified();
        const std::string prefix = std::string("dhcpProbe.") + phase;
        recordScalar((prefix + ".unassigned").c_str(), unspecified ? 1 : 0);
        recordScalar((prefix + ".address").c_str(),
                     static_cast<double>(address.getInt()));
        recordScalar((prefix + ".netmask").c_str(),
                     static_cast<double>(mask.getInt()));
        EV_INFO << "DHCP_IPV4_NATIVE_PROBE " << phase
                << " client.eth0=" << address << "/" << mask
                << " t=" << simTime() << "\n";
    }

  protected:
    int numInitStages() const override {
        return inet::InitStageRegistry::getInstance().getNumInitStages();
    }

    void initialize(int stage) override {
        // This is the last INET initialization stage, *before* any t=0
        // network event/DHCPDISCOVER, after the IPv4 configurator ran.
        if (stage == inet::INITSTAGE_LAST) {
            snapshot("before");
            scheduleAt(SimTime(1, SIMTIME_S),
                       new cMessage("sample-native-dhcp-ipv4-after"));
        }
    }

    void handleMessage(cMessage *msg) override {
        if (strcmp(msg->getName(), "sample-native-dhcp-ipv4-after") != 0)
            throw cRuntimeError("DHCP probe received unrecognized message");
        delete msg;
        snapshot("after");
    }
};

Define_Module(DhcpInterfaceAddressProbe);
