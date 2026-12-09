// Minimal Sim-owned native observation of actual OMNeT++ gate vector sizes.
// Explicitly separate runtime instance observations from NED source defaults.
#include <omnetpp.h>

using namespace omnetpp;

class GateVectorSizeProbe final : public cSimpleModule {
  protected:
    void initialize() override {
        scheduleAt(simTime(), new cMessage("probe-real-gate-sizes"));
    }

    void handleMessage(cMessage *message) override {
        delete message;
        auto *network = getParentModule();
        if (network == nullptr)
            throw cRuntimeError("gate probe has no network parent");
        const struct {
            const char *module;
            const char *gate;
            const char *scalar;
        } observed[] = {
            {"hostB", "ethg", "probe.hostB.ethg"},
            {"hostB", "pppg", "probe.hostB.pppg"},
            {"hostA", "radioIn", "probe.hostA.radioIn"},
            {"accessPoint", "radioIn", "probe.accessPoint.radioIn"},
            {"accessPoint", "ethg", "probe.accessPoint.ethg"},
        };
        for (const auto& item : observed) {
            cModule *module = network->getSubmodule(item.module);
            if (module == nullptr || !module->hasGate(item.gate))
                throw cRuntimeError("missing required native gate %s.%s",
                                    item.module, item.gate);
            int count = module->gateSize(item.gate);
            if (count < 0 || count > 256)
                throw cRuntimeError("unbounded native gate count on %s.%s",
                                    item.module, item.gate);
            recordScalar(item.scalar, count);
            EV_INFO << "SIM_GATE_VECTOR_PROBE " << item.scalar
                    << "=" << count << "\n";
        }
        // A vector may exist without a physical link. Count connected
        // bidirectional gate pairs directly on the native module.
        cModule *hostB = network->getSubmodule("hostB");
        if (hostB == nullptr)
            throw cRuntimeError("hostB missing for native connection observation");
        int connectedPairs = 0;
        int unconnectedPairs = 0;
        const int gateCount = hostB->gateSize("ethg");
        for (int i = 0; i < gateCount; ++i) {
            const bool connectedIn =
                hostB->gateHalf("ethg", cGate::INPUT, i)->isConnectedOutside();
            const bool connectedOut =
                hostB->gateHalf("ethg", cGate::OUTPUT, i)->isConnectedOutside();
            if (connectedIn != connectedOut)
                throw cRuntimeError("hostB ethg[%d] has asymmetric external cabling", i);
            connectedPairs += connectedIn ? 1 : 0;
            unconnectedPairs += connectedIn ? 0 : 1;
        }
        recordScalar("probe.hostB.ethg.connectedPairs", connectedPairs);
        recordScalar("probe.hostB.ethg.unconnectedPairs", unconnectedPairs);
        endSimulation();
    }
};

Define_Module(GateVectorSizeProbe);
