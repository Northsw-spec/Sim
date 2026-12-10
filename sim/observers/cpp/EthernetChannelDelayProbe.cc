// Narrow native instance proof for one actual INET Eth100M bidirectional link.
// No Python-derived "delay" or fictitious packet events are reported here.
#include <omnetpp.h>
#include <cmath>

using namespace omnetpp;

class EthernetChannelDelayProbe final : public cSimpleModule {
  protected:
    void initialize() override {
        scheduleAt(simTime(), new cMessage("observe-actual-ethernet-channels"));
    }

    void handleMessage(cMessage *event) override {
        delete event;
        cModule *network = getParentModule();
        if (!network)
            throw cRuntimeError("channel delay probe lacks a parent network");
        const struct {
            const char *node;
            const char *delayScalar;
            const char *rateScalar;
        } observed[] = {
            {"accessPoint", "probe.ap.ethg0.delaySeconds", "probe.ap.ethg0.datarateBps"},
            {"hostB", "probe.hostB.ethg0.delaySeconds", "probe.hostB.ethg0.datarateBps"},
        };
        for (const auto& item : observed) {
            cModule *node = network->getSubmodule(item.node);
            if (!node || !node->hasGate("ethg") || node->gateSize("ethg") != 1)
                throw cRuntimeError("native %s.ethg[0] has no unique gate", item.node);
            cGate *output = node->gateHalf("ethg", cGate::OUTPUT, 0);
            cGate *input = node->gateHalf("ethg", cGate::INPUT, 0);
            if (!output->isConnectedOutside() || !input->isConnectedOutside())
                throw cRuntimeError("native %s.ethg[0] is not wired both ways", item.node);
            cChannel *channel = output->getChannel();
            auto *datarate = dynamic_cast<cDatarateChannel *>(channel);
            if (!datarate)
                throw cRuntimeError("native %s.ethg[0] has no DatarateChannel", item.node);
            const double seconds = datarate->getDelay().dbl();
            const double bps = datarate->getDatarate();
            if (!std::isfinite(seconds) || seconds < 0 ||
                    !std::isfinite(bps) || bps <= 0)
                throw cRuntimeError("native %s.ethg[0] has invalid channel values", item.node);
            recordScalar(item.delayScalar, seconds);
            recordScalar(item.rateScalar, bps);
        }
        // Do NOT endSimulation(): the entire original UDP/Wi-Fi bridge
        // experiment must continue. Its real INET receiver scalar is a
        // separately required positive data-plane observation.
    }
};

Define_Module(EthernetChannelDelayProbe);
