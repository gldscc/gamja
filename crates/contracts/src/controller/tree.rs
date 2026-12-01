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

    fn make_nodes(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("node-{i:05}")).collect()
    }

    fn verify_tree(nodes: &[String], expected_max: u8) {
        let pos: BTreeMap<&str, TreePosition> = nodes
            .iter()
            .map(|id| (id.as_str(), compute_tree_position(nodes, id).unwrap()))
            .collect();
        let mut max_depth = 0u8;
        for (&id, p) in &pos {
            assert!(
                (1..=expected_max).contains(&p.depth) && p.children_node_ids.len() <= TREE_FANOUT
            );
            max_depth = max_depth.max(p.depth);
            if p.depth == 1 {
                assert!(p.parent_node_id.is_none() && p.fallback_parent_node_id.is_none());
            } else {
                let (par, fb) = (
                    p.parent_node_id.as_deref().unwrap(),
                    p.fallback_parent_node_id.as_deref().unwrap(),
                );
                assert!(par != id && fb != id && par != fb);
                assert_eq!((pos[par].depth + 1, pos[fb].depth + 1), (p.depth, p.depth));
                assert!(pos[par].children_node_ids.iter().any(|c| c == id));
            }
            let mut seen = BTreeSet::new();
            for c in &p.children_node_ids {
                assert!(
                    seen.insert(c.as_str())
                        && pos[c.as_str()].parent_node_id.as_deref() == Some(id)
                );
            }
        }
        assert_eq!(max_depth, expected_max);
        for use_fb in [false, true] {
            for &id in pos.keys() {
                let (mut cur, mut visited) = (Some(id), BTreeSet::new());
                while let Some(node) = cur {
                    assert!(visited.insert(node) && visited.len() <= usize::from(expected_max));
                    cur = if use_fb {
                        pos[node].fallback_parent_node_id.as_deref()
                    } else {
                        pos[node].parent_node_id.as_deref()
                    };
                }
            }
        }
    }

    #[test]
    fn tree_position_scales_deterministically_with_disjoint_fallback() {
        assert!(compute_tree_position(&[], "node-0").is_none());
        assert!(compute_tree_position(&make_nodes(3), "missing").is_none());
        for (n, d) in [(3, 1), (32, 1), (100, 2), (1_024, 2), (1_025, 3)] {
            verify_tree(&make_nodes(n), d);
        }
        let nodes = make_nodes(10_000);
        verify_tree(&nodes, 3);
        let leaf = compute_tree_position(&nodes, &nodes[5_000]).unwrap();
        let (p1, p2) = (
            leaf.parent_node_id.unwrap(),
            leaf.fallback_parent_node_id.unwrap(),
        );
        assert_ne!(p1, p2);
        assert_ne!(
            compute_tree_position(&nodes, &p1).unwrap().parent_node_id,
            compute_tree_position(&nodes, &p2).unwrap().parent_node_id
        );
        let reduced: Vec<_> = nodes.into_iter().filter(|id| id != &p1).collect();
        let rec = compute_tree_position(&reduced, "node-05000").unwrap();
        assert!(rec.depth == 3 && rec.parent_node_id.is_some());
    }
}
