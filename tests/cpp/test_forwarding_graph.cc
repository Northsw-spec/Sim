// Compile this *exact* observer algorithm without OMNeT++ dependencies.
#include "../../sim/observers/cpp/ForwardingGraph.h"

#include <cassert>
#include <utility>
#include <vector>

using sim::observers::analyzeForwardingGraph;

int main()
{
    const auto tree = analyzeForwardingGraph(3, {{0, 1}, {1, 2}});
    assert(tree.loopFree && tree.connected && tree.tree);

    const auto ring = analyzeForwardingGraph(3, {{0, 1}, {1, 2}, {2, 0}});
    assert(!ring.loopFree && ring.connected && !ring.tree);

    // Regression: a disconnected cycle cannot hide behind an isolated root.
    const auto disconnectedRing = analyzeForwardingGraph(
        4, {{1, 2}, {2, 3}, {3, 1}});
    assert(!disconnectedRing.loopFree && !disconnectedRing.connected && !disconnectedRing.tree);

    const auto forest = analyzeForwardingGraph(4, {{0, 1}, {2, 3}});
    assert(forest.loopFree && !forest.connected && !forest.tree);

    const auto parallel = analyzeForwardingGraph(2, {{0, 1}, {0, 1}});
    assert(!parallel.loopFree && parallel.connected && !parallel.tree);

    const auto single = analyzeForwardingGraph(1, {});
    assert(single.loopFree && single.connected && single.tree);

    // A cable returning to a second port on the same bridge is also a cycle.
    const auto selfLink = analyzeForwardingGraph(1, {{0, 0}});
    assert(!selfLink.loopFree && selfLink.connected && !selfLink.tree);

    const auto empty = analyzeForwardingGraph(0, {});
    assert(empty.loopFree && !empty.connected && !empty.tree);

    // Large chain must not recurse or exhaust the C++ stack.
    std::vector<std::pair<int, int>> chain;
    for (int i = 1; i < 10000; ++i)
        chain.emplace_back(i - 1, i);
    const auto large = analyzeForwardingGraph(10000, chain);
    assert(large.loopFree && large.connected && large.tree);

    bool rejected = false;
    try {
        (void)analyzeForwardingGraph(2, {{0, 3}});
    }
    catch (const std::invalid_argument&) {
        rejected = true;
    }
    assert(rejected);
}

