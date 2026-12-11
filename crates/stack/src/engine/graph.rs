//! Acyclic resource dependency graph with deterministic topological level decomposition.

use crate::engine::digest::canonical_json_digest;
use crate::engine::error::GraphError;
use crate::engine::types::{Digest, ResourceAddr, ResourceNode};
use std::collections::{BTreeMap, BTreeSet};

/// Validated, acyclic dependency graph of desired [`ResourceNode`]s.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceGraph {
    nodes: BTreeMap<ResourceAddr, ResourceNode>,
    dependents: BTreeMap<ResourceAddr, Vec<ResourceAddr>>,
    levels: Vec<Vec<ResourceAddr>>,
    level_of: BTreeMap<ResourceAddr, usize>,
    spec_digest: Digest,
}

impl ResourceGraph {
    /// Builds a [`ResourceGraph`], rejecting duplicate addresses, dangling dependencies, and cycles.
    pub fn new(nodes: Vec<ResourceNode>) -> Result<Self, GraphError> {
        let mut graph = Self::build(nodes, None)?;
        let ordered: Vec<&ResourceNode> = graph.nodes.values().collect();
        graph.spec_digest = canonical_json_digest(&ordered).unwrap_or_default();
        Ok(graph)
    }

    /// Builds a [`ResourceGraph`] carrying an explicit upstream `spec_digest` (e.g. from lowering).
    pub fn with_spec_digest(
        nodes: Vec<ResourceNode>,
        spec_digest: Digest,
    ) -> Result<Self, GraphError> {
        Self::build(nodes, Some(spec_digest))
    }

    fn build(
        raw_nodes: Vec<ResourceNode>,
        spec_digest: Option<Digest>,
    ) -> Result<Self, GraphError> {
        let mut nodes: BTreeMap<ResourceAddr, ResourceNode> = BTreeMap::new();
        for mut node in raw_nodes {
            if nodes.contains_key(&node.addr) {
                return Err(GraphError::DuplicateNode(node.addr));
            }
            // Deduplicate and sort dependencies for canonical determinism.
            let unique_deps: BTreeSet<ResourceAddr> = node.deps.into_iter().collect();
            node.deps = unique_deps.into_iter().collect();
            nodes.insert(node.addr.clone(), node);
        }

        // Validate dependencies exist and build reverse adjacency + in-degree counts.
        let mut in_degree: BTreeMap<ResourceAddr, usize> = BTreeMap::new();
        let mut dependents: BTreeMap<ResourceAddr, Vec<ResourceAddr>> = BTreeMap::new();
        for addr in nodes.keys() {
            in_degree.insert(addr.clone(), 0);
            dependents.insert(addr.clone(), Vec::new());
        }

        for (addr, node) in &nodes {
            for dep in &node.deps {
                if dep == addr {
                    return Err(GraphError::Cycle(vec![addr.clone(), addr.clone()]));
                }
                if !nodes.contains_key(dep) {
                    return Err(GraphError::DanglingDep {
                        from: addr.clone(),
                        missing: dep.clone(),
                    });
                }
                if let Some(deg) = in_degree.get_mut(addr) {
                    *deg += 1;
                }
                if let Some(rev) = dependents.get_mut(dep) {
                    rev.push(addr.clone());
                }
            }
        }
        for rev in dependents.values_mut() {
            rev.sort();
        }

        // Kahn's algorithm grouped by topological level (sorted deterministically per level).
        let mut current: BTreeSet<ResourceAddr> = in_degree
            .iter()
            .filter(|&(_, &deg)| deg == 0)
            .map(|(addr, _)| addr.clone())
            .collect();

        let mut levels: Vec<Vec<ResourceAddr>> = Vec::new();
        let mut level_of: BTreeMap<ResourceAddr, usize> = BTreeMap::new();
        let mut placed = 0usize;

        while !current.is_empty() {
            let level_idx = levels.len();
            let level: Vec<ResourceAddr> = current.iter().cloned().collect();
            let mut next: BTreeSet<ResourceAddr> = BTreeSet::new();

            for addr in &level {
                placed += 1;
                level_of.insert(addr.clone(), level_idx);
                if let Some(revs) = dependents.get(addr) {
                    for dep_addr in revs {
                        if let Some(deg) = in_degree.get_mut(dep_addr) {
                            *deg -= 1;
                            if *deg == 0 {
                                next.insert(dep_addr.clone());
                            }
                        }
                    }
                }
            }

            levels.push(level);
            current = next;
        }

        if placed != nodes.len() {
            let remaining: BTreeSet<ResourceAddr> = in_degree
                .into_iter()
                .filter_map(|(addr, deg)| (deg > 0).then_some(addr))
                .collect();
            return Err(GraphError::Cycle(extract_cycle(&nodes, &remaining)));
        }

        Ok(Self {
            nodes,
            dependents,
            levels,
            level_of,
            spec_digest: spec_digest.unwrap_or_default(),
        })
    }

    /// Returns the topological levels (`levels()[0]` has no dependencies; each subsequent level
    /// depends only on earlier levels).
    pub fn levels(&self) -> &[Vec<ResourceAddr>] {
        &self.levels
    }

    /// Returns a node by address.
    pub fn node(&self, addr: &ResourceAddr) -> Option<&ResourceNode> {
        self.nodes.get(addr)
    }

    /// Returns all nodes in deterministic address order.
    pub fn nodes(&self) -> &BTreeMap<ResourceAddr, ResourceNode> {
        &self.nodes
    }

    /// Returns direct dependents of `addr` in deterministic address order.
    pub fn dependents(&self, addr: &ResourceAddr) -> &[ResourceAddr] {
        self.dependents.get(addr).map_or(&[], Vec::as_slice)
    }

    /// Returns all nodes that transitively depend on `addr`.
    pub fn transitive_dependents(&self, addr: &ResourceAddr) -> BTreeSet<ResourceAddr> {
        let mut visited = BTreeSet::new();
        let mut stack: Vec<ResourceAddr> = self.dependents(addr).to_vec();
        while let Some(curr) = stack.pop() {
            if visited.insert(curr.clone()) {
                for next in self.dependents(&curr) {
                    if !visited.contains(next) {
                        stack.push(next.clone());
                    }
                }
            }
        }
        visited
    }

    /// Returns the topological level index of `addr`, if present in the graph.
    pub fn level_of(&self, addr: &ResourceAddr) -> Option<usize> {
        self.level_of.get(addr).copied()
    }

    /// Canonical digest representing the desired graph/spec.
    pub fn spec_digest(&self) -> &Digest {
        &self.spec_digest
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

/// Deterministic cycle extraction over nodes that remained unplaced after Kahn's algorithm.
fn extract_cycle(
    nodes: &BTreeMap<ResourceAddr, ResourceNode>,
    remaining: &BTreeSet<ResourceAddr>,
) -> Vec<ResourceAddr> {
    // 0 = unvisited, 1 = on active stack, 2 = fully explored
    let mut color: BTreeMap<&ResourceAddr, u8> = BTreeMap::new();
    let mut stack: Vec<ResourceAddr> = Vec::new();

    fn dfs<'a>(
        curr: &'a ResourceAddr,
        nodes: &'a BTreeMap<ResourceAddr, ResourceNode>,
        remaining: &BTreeSet<ResourceAddr>,
        color: &mut BTreeMap<&'a ResourceAddr, u8>,
        stack: &mut Vec<ResourceAddr>,
    ) -> Option<Vec<ResourceAddr>> {
        color.insert(curr, 1);
        stack.push(curr.clone());

        if let Some(node) = nodes.get(curr) {
            for dep in &node.deps {
                if !remaining.contains(dep) {
                    continue;
                }
                match color.get(dep).copied().unwrap_or(0) {
                    1 => {
                        let start = stack.iter().position(|a| a == dep).unwrap_or(0);
                        let mut cycle = stack[start..].to_vec();
                        cycle.push(dep.clone());
                        return Some(cycle);
                    }
                    0 => {
                        if let Some(cycle) = dfs(dep, nodes, remaining, color, stack) {
                            return Some(cycle);
                        }
                    }
                    _ => {}
                }
            }
        }

        stack.pop();
        color.insert(curr, 2);
        None
    }

    for start in remaining {
        if color.get(start).copied().unwrap_or(0) == 0
            && let Some(cycle) = dfs(start, nodes, remaining, &mut color, &mut stack)
        {
            return cycle;
        }
    }

    remaining.iter().cloned().collect()
}
