//! Deterministic bidirectional `k = 32` tree topology for 10,000+ node control-plane fanout
//! and aggregated liveness reporting (`unsafe_code` forbidden at crate level).

use serde::{Deserialize, Serialize};

/// Maximum branching factor at every tier of the control-plane overlay tree.
pub const TREE_FANOUT: usize = 32;

const L1_CAP: usize = TREE_FANOUT;
const L2_CAP: usize = TREE_FANOUT * (TREE_FANOUT - 1); // 992 (<= 1,024)
const L3_CAP: usize = L2_CAP * TREE_FANOUT; // 31,744 (total 32 + 992 + 31,744 = 32,768)
const L2_START: usize = L1_CAP;
const L3_START: usize = L2_START + L2_CAP; // 1,024
const L4_START: usize = L3_START + L3_CAP; // 32,768

/// Computed position of one live node inside the deterministic `k = 32` overlay tree.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TreePosition {
    /// 1-based depth from the controller (`1` = direct controller hop, max `3` up to 32,768 nodes).
    pub depth: u8,
    /// Primary upstream parent node ID (`None` means direct controller connection).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_node_id: Option<String>,
    /// Deterministic secondary upstream parent on primary parent failure (`None` for direct L1 roots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_parent_node_id: Option<String>,
    /// Direct downstream child node IDs assigned to this node (`len() <= TREE_FANOUT`).
    #[serde(default)]
    pub children_node_ids: Vec<String>,
}

fn find_node_index(sorted_live_nodes: &[String], self_node_id: &str) -> Option<usize> {
    sorted_live_nodes
        .binary_search_by(|candidate| candidate.as_str().cmp(self_node_id))
        .ok()
        .or_else(|| sorted_live_nodes.iter().position(|id| id == self_node_id))
}

fn collect_children(
    sorted_live_nodes: &[String],
    child_level_start: usize,
    child_level_end: usize,
    self_offset_in_level: usize,
    parent_level_width: usize,
) -> Vec<String> {
    let n = sorted_live_nodes.len();
    let end = n.min(child_level_end);
    if end <= child_level_start {
        return Vec::new();
    }
    let mut children = Vec::new();
    let mut idx = child_level_start + self_offset_in_level;
    while idx < end {
        children.push(sorted_live_nodes[idx].clone());
        idx += parent_level_width;
    }
    children
}

/// Compute `self_node_id`'s deterministic `k = 32` tree position over `sorted_live_nodes`.
///
/// - `N <= 32`: depth 1 direct path (`parent_node_id = None`, `children = []`).
/// - `33..=1_024`: depth 2 (`32` L1 roots, `<= 31` L2 children per root).
/// - `1_025..=32_768`: depth 3 (`L1 = 32`, `L2 = 992`, `L3 <= 31_744`, branching `<= 32`).
pub fn compute_tree_position(
    sorted_live_nodes: &[String],
    self_node_id: &str,
) -> Option<TreePosition> {
    let n = sorted_live_nodes.len();
    if n == 0 {
        return None;
    }
    let idx = find_node_index(sorted_live_nodes, self_node_id)?;

    if n <= TREE_FANOUT {
        return Some(TreePosition {
            depth: 1,
            parent_node_id: None,
            fallback_parent_node_id: None,
            children_node_ids: Vec::new(),
        });
    }

    if idx < L1_CAP {
        return Some(TreePosition {
            depth: 1,
            parent_node_id: None,
            fallback_parent_node_id: None,
            children_node_ids: collect_children(sorted_live_nodes, L2_START, L3_START, idx, L1_CAP),
        });
    }

    if idx < L3_START {
        let offset = idx - L2_START;
        let parent_idx = offset % L1_CAP;
        let fallback_idx = (parent_idx + 1) % L1_CAP;
        return Some(TreePosition {
            depth: 2,
            parent_node_id: Some(sorted_live_nodes[parent_idx].clone()),
            fallback_parent_node_id: Some(sorted_live_nodes[fallback_idx].clone()),
            children_node_ids: collect_children(
                sorted_live_nodes,
                L3_START,
                L4_START,
                offset,
                L2_CAP,
            ),
        });
    }

    if idx < L4_START {
        let offset = idx - L3_START;
        let parent_offset = offset % L2_CAP;
        let parent_idx = L2_START + parent_offset;
        let fallback_idx = L2_START + ((parent_offset + 1) % L2_CAP);
        let l5_start = L4_START + L3_CAP * TREE_FANOUT;
        return Some(TreePosition {
            depth: 3,
            parent_node_id: Some(sorted_live_nodes[parent_idx].clone()),
            fallback_parent_node_id: Some(sorted_live_nodes[fallback_idx].clone()),
            children_node_ids: collect_children(
                sorted_live_nodes,
                L4_START,
                l5_start,
                offset,
                L3_CAP,
            ),
        });
    }

    // General deterministic fallback for clusters exceeding 32,768 nodes.
    let mut depth: u8 = 4;
    let mut prev_start = L3_START;
    let mut prev_cap = L3_CAP;
    let mut cur_start = L4_START;
    let mut cur_cap = prev_cap.saturating_mul(TREE_FANOUT);
    loop {
        let next_start = cur_start.saturating_add(cur_cap);
        if idx < next_start || cur_cap == usize::MAX {
            let offset = idx - cur_start;
            let parent_offset = offset % prev_cap;
            let parent_idx = prev_start + parent_offset;
            let fallback_idx = prev_start + ((parent_offset + 1) % prev_cap);
            let next_cap = cur_cap.saturating_mul(TREE_FANOUT);
            let children = collect_children(
                sorted_live_nodes,
                next_start,
                next_start.saturating_add(next_cap),
                offset,
                cur_cap,
            );
            return Some(TreePosition {
                depth,
                parent_node_id: Some(sorted_live_nodes[parent_idx].clone()),
                fallback_parent_node_id: Some(sorted_live_nodes[fallback_idx].clone()),
                children_node_ids: children,
            });
        }
        depth = depth.saturating_add(1);
        prev_start = cur_start;
        prev_cap = cur_cap;
        cur_start = next_start;
        cur_cap = prev_cap.saturating_mul(TREE_FANOUT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{BTreeMap, BTreeSet};

    fn make_nodes(count: usize) -> Vec<String> {
        (0..count).map(|i| format!("node-{i:05}")).collect()
    }

    fn verify_tree_invariants(nodes: &[String], expected_max_depth: u8) {
        let positions: BTreeMap<&str, TreePosition> = nodes
            .iter()
            .map(|id| {
                let pos = compute_tree_position(nodes, id)
                    .unwrap_or_else(|| panic!("missing position for {id}"));
                (id.as_str(), pos)
            })
            .collect();

        assert_eq!(positions.len(), nodes.len());

        let mut max_depth = 0u8;
        let mut child_to_parent: BTreeMap<&str, Option<&str>> = BTreeMap::new();

        for (id, pos) in &positions {
            assert!(pos.depth >= 1 && pos.depth <= expected_max_depth);
            max_depth = max_depth.max(pos.depth);
            assert!(
                pos.children_node_ids.len() <= TREE_FANOUT,
                "branching {} exceeded {TREE_FANOUT} at {id}",
                pos.children_node_ids.len()
            );
            if pos.depth == 1 {
                assert!(pos.parent_node_id.is_none());
                assert!(pos.fallback_parent_node_id.is_none());
            } else {
                let parent = pos
                    .parent_node_id
                    .as_deref()
                    .expect("non-root must have parent");
                let fallback = pos
                    .fallback_parent_node_id
                    .as_deref()
                    .expect("non-root must have fallback parent");
                assert_ne!(parent, *id);
                assert_ne!(fallback, *id);
                assert_ne!(parent, fallback);

                let parent_pos = &positions[parent];
                let fallback_pos = &positions[fallback];
                assert_eq!(parent_pos.depth + 1, pos.depth);
                assert_eq!(fallback_pos.depth + 1, pos.depth);
                assert!(
                    parent_pos.children_node_ids.iter().any(|c| c == id),
                    "parent {parent} missing child {id}"
                );
            }

            let mut seen_children = BTreeSet::new();
            for child in &pos.children_node_ids {
                assert!(seen_children.insert(child.as_str()));
                let child_pos = &positions[child.as_str()];
                assert_eq!(child_pos.parent_node_id.as_deref(), Some(*id));
            }
            child_to_parent.insert(*id, pos.parent_node_id.as_deref());
        }

        assert_eq!(max_depth, expected_max_depth);

        // Verify zero cycles across both primary and fallback parent pointers.
        for use_fallback in [false, true] {
            for &id in positions.keys() {
                let mut cur = Some(id);
                let mut steps = 0usize;
                let mut visited = BTreeSet::new();
                while let Some(node) = cur {
                    assert!(
                        visited.insert(node),
                        "cycle detected at {node} (fallback={use_fallback})"
                    );
                    steps += 1;
                    assert!(steps <= usize::from(expected_max_depth));
                    let pos = &positions[node];
                    cur = if use_fallback {
                        pos.fallback_parent_node_id.as_deref()
                    } else {
                        pos.parent_node_id.as_deref()
                    };
                }
            }
        }
    }

    #[test]
    fn tree_position_direct_and_small_clusters() {
        assert!(compute_tree_position(&[], "node-0").is_none());

        let nodes_3 = make_nodes(3);
        assert!(compute_tree_position(&nodes_3, "missing").is_none());
        verify_tree_invariants(&nodes_3, 1);
        for id in &nodes_3 {
            let pos = compute_tree_position(&nodes_3, id).unwrap();
            assert_eq!(pos.depth, 1);
            assert!(pos.parent_node_id.is_none());
            assert!(pos.fallback_parent_node_id.is_none());
            assert!(pos.children_node_ids.is_empty());
        }

        let nodes_32 = make_nodes(32);
        verify_tree_invariants(&nodes_32, 1);
        for id in &nodes_32 {
            let pos = compute_tree_position(&nodes_32, id).unwrap();
            assert_eq!(pos.depth, 1);
            assert!(pos.children_node_ids.is_empty());
        }
    }

    #[test]
    fn tree_position_scales_deterministically_to_10k_nodes() {
        let nodes_100 = make_nodes(100);
        verify_tree_invariants(&nodes_100, 2);

        let nodes_1024 = make_nodes(1_024);
        verify_tree_invariants(&nodes_1024, 2);

        let nodes_1025 = make_nodes(1_025);
        verify_tree_invariants(&nodes_1025, 3);

        let nodes_10k = make_nodes(10_000);
        verify_tree_invariants(&nodes_10k, 3);

        // Parent failure deterministic fallback: L3 node's fallback parent is healthy L2 node
        // under a different L1 root, and removing the failed parent preserves determinism.
        let leaf_pos = compute_tree_position(&nodes_10k, &nodes_10k[5_000]).unwrap();
        assert_eq!(leaf_pos.depth, 3);
        let failed_parent = leaf_pos.parent_node_id.clone().unwrap();
        let fallback_parent = leaf_pos.fallback_parent_node_id.clone().unwrap();
        assert_ne!(failed_parent, fallback_parent);

        let p1 = compute_tree_position(&nodes_10k, &failed_parent).unwrap();
        let p2 = compute_tree_position(&nodes_10k, &fallback_parent).unwrap();
        assert_ne!(p1.parent_node_id, p2.parent_node_id);

        // Removing the failed parent still yields a valid cycle-free tree with depth <= 3.
        let reduced: Vec<String> = nodes_10k
            .into_iter()
            .filter(|id| id != &failed_parent)
            .collect();
        let recomputed = compute_tree_position(&reduced, "node-05000").unwrap();
        assert_eq!(recomputed.depth, 3);
        assert!(recomputed.parent_node_id.is_some());
    }
}
