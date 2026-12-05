// SPDX-License-Identifier: MIT

package sim.observers;

import inet.common.SimpleModule;

simple StpResultRecorder extends SimpleModule
{
    parameters:
        @class(::sim::observers::StpResultRecorder);
        double checkTime @unit(s) = default(3s);
        @display("i=block/cogwheel");
}
