use contracts::{controller::ReplicaGroupRecord, replication::ReplicaGroupId};
use std::{collections::BTreeMap, sync::Arc};

pub(super) fn apply_group_delta(
    replica_groups: &mut Arc<BTreeMap<ReplicaGroupId, Arc<ReplicaGroupRecord>>>,
    groups: Vec<ReplicaGroupRecord>,
    removed: &[ReplicaGroupId],
    record_ring: bool,
) -> BTreeMap<ReplicaGroupId, Arc<ReplicaGroupRecord>> {
    let mut dedup_groups = BTreeMap::new();
    if removed.is_empty() && groups.is_empty() {
        return dedup_groups;
    }
    let map = Arc::make_mut(replica_groups);
    for gid in removed {
        map.remove(gid);
    }
    for group in groups {
        let arc_group = Arc::new(group);
        if record_ring {
            dedup_groups.insert(arc_group.group_id, Arc::clone(&arc_group));
        }
        map.insert(arc_group.group_id, arc_group);
    }
    dedup_groups
}

pub(super) fn apply_arc_map_delta<T: Clone>(
    target: &mut Arc<BTreeMap<Arc<str>, Arc<T>>>,
    upserts: Vec<T>,
    deletes: Vec<String>,
    key_fn: impl Fn(&T) -> &str,
) {
    if deletes.is_empty() && upserts.is_empty() {
        return;
    }
    let map = Arc::make_mut(target);
    for id in deletes {
        map.remove(id.as_str());
    }
    for item in upserts {
        let key: Arc<str> = Arc::from(key_fn(&item));
        map.insert(key, Arc::new(item));
    }
}
