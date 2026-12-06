// SPDX-License-Identifier: MIT
#pragma once

// Pure graph analysis for the observed forwarding-state links. No OMNeT++
// dependency: the very same algorithm can be compiled and tested in source CI.
#include <numeric>
#include <stdexcept>
#include <utility>
#include <vector>

namespace sim::observers {

struct ForwardingGraphResult {
    bool loopFree;
    bool connected;
    bool tree;
};

inline ForwardingGraphResult analyzeForwardingGraph(
        int nodeCount, const std::vector<std::pair<int, int>>& activeLinks)
{
    if (nodeCount < 0)
        throw std::invalid_argument("negative forwarding graph node count");

    // A disjoint-set forest checks *all* connected components. Traversing only
    // vertex zero can incorrectly report loopFree on a disconnected cycle.
    std::vector<int> parent(nodeCount);
    std::vector<int> size(nodeCount, 1);
    std::iota(parent.begin(), parent.end(), 0);
    const auto findRoot = [&parent](int node) {
        while (parent[node] != node) {
            parent[node] = parent[parent[node]];
            node = parent[node];
        }
        return node;
    };

    int components = nodeCount;
    bool loopFree = true;
    for (const auto& link : activeLinks) {
        const int from = link.first;
        const int to = link.second;
        if (from < 0 || from >= nodeCount || to < 0 || to >= nodeCount)
            throw std::invalid_argument("forwarding graph edge references an unknown node");
        int a = findRoot(from);
        int b = findRoot(to);
        if (a == b) {
            loopFree = false;  // Cycle, self-link, or parallel active link.
            continue;
        }
        if (size[a] < size[b])
            std::swap(a, b);
        parent[b] = a;
        size[a] += size[b];
        --components;
    }
    const bool connected = nodeCount > 0 && components == 1;
    return {loopFree, connected, loopFree && connected};
}

} // namespace sim::observers

