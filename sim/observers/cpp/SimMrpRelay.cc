// SPDX-License-Identifier: LGPL-3.0-or-later
// INET 4.7.0's MrpRelay uses bitwise tests for the MRP address prefix.
// Those tests also match the Ethernet broadcast address and prevent ARP
// from crossing ring ports. Restrict classification to the MRP address range.
#include "inet/linklayer/mrp/MrpRelay.h"
#include "inet/linklayer/common/MacAddress.h"

using namespace inet;

class SimMrpRelay final : public MrpRelay
{
  protected:
    bool isMrpMulticast(MacAddress address) override
    {
        return address.getAddressByte(0) == 0x01
            && address.getAddressByte(1) == 0x15
            && address.getAddressByte(2) == 0x4e
            && address.getAddressByte(3) == 0x00
            && address.getAddressByte(4) == 0x00
            && address.getAddressByte(5) <= 0x05;
    }
};

Define_Module(SimMrpRelay);
