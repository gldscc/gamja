use contracts::{controller::AgentRecord, replication::ReplicaId};
use std::{collections::BTreeMap, sync::Arc};

pub(super) fn find_agent_pos(
    sorted: &[Arc<AgentRecord>],
    node_id: &str,
    replica_id: ReplicaId,
) -> std::result::Result<usize, usize> {
    sorted.binary_search_by(|a| (a.node_id.as_str(), a.replica_id).cmp(&(node_id, replica_id)))
}

pub(super) fn remove_agent_from_sorted(sorted: &mut Vec<Arc<AgentRecord>>, agent: &AgentRecord) {
    if let Ok(idx) = find_agent_pos(sorted, &agent.node_id, agent.replica_id) {
        sorted.remove(idx);
    }
}

pub(super) fn sync_node_index_after_removal(
    agents_by_node: &mut Arc<BTreeMap<Arc<str>, ReplicaId>>,
    sorted: &[Arc<AgentRecord>],
    node_id: &str,
    removed_rid: ReplicaId,
) {
    if agents_by_node.get(node_id) != Some(&removed_rid) {
        return;
    }
    let by_node = Arc::make_mut(agents_by_node);
    by_node.remove(node_id);
    let idx = sorted.partition_point(|a| a.node_id.as_str() < node_id);
    if let Some(next) = sorted.get(idx)
        && next.node_id == node_id
    {
        by_node.insert(Arc::from(node_id), next.replica_id);
    }
}

pub(super) fn insert_agent_into_sorted_and_index(
    sorted: &mut Vec<Arc<AgentRecord>>,
    agents_by_node: &mut Arc<BTreeMap<Arc<str>, ReplicaId>>,
    agent: Arc<AgentRecord>,
) {
    let rid = agent.replica_id;
    let node_id = agent.node_id.as_str();
    match find_agent_pos(sorted, node_id, rid) {
        Ok(idx) => sorted[idx] = agent,
        Err(idx) => {
            let update_index = match agents_by_node.get(node_id) {
                None => true,
                Some(&existing) => rid < existing,
            };
            if update_index {
                Arc::make_mut(agents_by_node).insert(Arc::from(node_id), rid);
            }
            sorted.insert(idx, agent);
        }
    }
}
