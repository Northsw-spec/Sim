package sim.observers;

import inet.linklayer.mrp.MrpRelay;

// Keep INET's MRP forwarding behavior while classifying only MRP destinations
// as MRP control traffic.
simple SimMrpRelay extends MrpRelay
{
    parameters:
        @class(SimMrpRelay);
}
