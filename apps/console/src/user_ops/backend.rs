//! Backend port trait and TablePort / Unavailable strategies for `UserOpsService`.

#[cfg(test)]
use crate::shared::controller_unavailable;
use crate::user_volumes_hooks::VolumeOwnerMeta;
use contracts::table::{
    AttributeValue, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar, MAX_QUERY_LIMIT,
    PlatformTableClient, PutItemReq, QueryReq, ReturnValues, TableKey,
    platform_specs::console_owners_spec,
};
use model::Result;
use std::{collections::BTreeMap, mem};

const KIND_TABLE_OWNER: &str = "table";
const KIND_BRANCH_OWNER: &str = "branch";
const KIND_AUTORAG_OWNER: &str = "autorag";
const KIND_VOLUME_OWNER: &str = "volume";
const MAX_OWNER_SCAN_PAGES: usize = 32;

/// Persistence port for User Space table/branch/autorag/volume ownership metadata.
///
/// Never stores standalone block volumes or snapshots; real volumes and COW snapshots
/// live exclusively in `gamja-agent`'s `pool::block` and `BranchStore`.
pub(crate) trait UserStateBackend: Send + Sync {
    #[cfg(test)]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>>;
    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()>;
    fn remove_table_owner(&self, table: &str) -> Result<()>;
    fn load_branch_owners(&self) -> Result<BTreeMap<String, String>>;
    fn save_branch_owner(&self, branch_id: &str, owner: &str) -> Result<()>;
    fn remove_branch_owner(&self, branch_id: &str) -> Result<()>;
    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>>;
    fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> Result<()>;
    fn remove_autorag_owner(&self, policy_id: &str) -> Result<()>;
    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>>;
    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>>;
    #[cfg(test)]
    fn save_volume_meta(&self, volume_id: &str, meta: &VolumeOwnerMeta) -> Result<()>;
}

/// Durable `_gamja.console.owners`-backed User Space metadata backend.
pub(crate) struct TableUserStateBackend {
    tables: PlatformTableClient,
}

impl TableUserStateBackend {
    pub(crate) fn new(tables: PlatformTableClient) -> Self {
        Self { tables }
    }

    fn key(kind: &str, resource_id: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(kind.to_owned()),
            sk: Some(KeyScalar::String(resource_id.to_owned())),
        }
    }

    fn put_record(&self, kind: &str, resource_id: &str, bytes: &[u8]) -> Result<()> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        let mut item = Item::new();
        item.insert(
            "resource_kind".to_owned(),
            AttributeValue::S(kind.to_owned()),
        );
        item.insert(
            "resource_id".to_owned(),
            AttributeValue::S(resource_id.to_owned()),
        );
        item.insert("val".to_owned(), AttributeValue::B(bytes.to_vec()));
        self.tables.tables().put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    fn delete_record(&self, kind: &str, resource_id: &str) -> Result<()> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        self.tables.tables().delete_item(&DeleteItemReq {
            table_id,
            key: Self::key(kind, resource_id),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    fn get_record(&self, kind: &str, resource_id: &str) -> Result<Option<Vec<u8>>> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        let resp = self.tables.tables().get_item(&GetItemReq {
            table_id,
            key: Self::key(kind, resource_id),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        Ok(resp.item.and_then(|it| match it.get("val") {
            Some(AttributeValue::B(b)) => Some(b.clone()),
            _ => None,
        }))
    }

    fn list_records(&self, kind: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        let mut out = Vec::new();
        let mut cursor = None;
        for _ in 0..MAX_OWNER_SCAN_PAGES {
            let mut resp = self.tables.tables().query(&QueryReq {
                table_id,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "resource_kind = :k".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":k".to_owned(),
                        AttributeValue::S(kind.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                scan_index_forward: true,
                consistent_read: true,
                limit: MAX_QUERY_LIMIT,
                exclusive_start_key: mem::take(&mut cursor),
            })?;
            for item in resp.items.drain(..) {
                if let (Some(AttributeValue::S(sk)), Some(AttributeValue::B(val))) =
                    (item.get("resource_id"), item.get("val"))
                {
                    out.push((sk.clone(), val.clone()));
                }
            }
            if resp.last_evaluated_key.is_none() {
                break;
            }
            cursor = resp.last_evaluated_key;
        }
        Ok(out)
    }

    fn load_str_owners(&self, kind: &str) -> Result<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        for (sk, raw) in self.list_records(kind)? {
            if let Ok(owner) = String::from_utf8(raw) {
                map.insert(sk, owner);
            }
        }
        Ok(map)
    }
}

impl UserStateBackend for TableUserStateBackend {
    #[cfg(test)]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        self.load_str_owners(KIND_TABLE_OWNER)
    }

    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.put_record(KIND_TABLE_OWNER, table, owner.as_bytes())
    }

    fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.delete_record(KIND_TABLE_OWNER, table)
    }

    fn load_branch_owners(&self) -> Result<BTreeMap<String, String>> {
        self.load_str_owners(KIND_BRANCH_OWNER)
    }

    fn save_branch_owner(&self, branch_id: &str, owner: &str) -> Result<()> {
        self.put_record(KIND_BRANCH_OWNER, branch_id, owner.as_bytes())
    }

    fn remove_branch_owner(&self, branch_id: &str) -> Result<()> {
        self.delete_record(KIND_BRANCH_OWNER, branch_id)
    }

    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>> {
        self.load_str_owners(KIND_AUTORAG_OWNER)
    }

    fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> Result<()> {
        self.put_record(KIND_AUTORAG_OWNER, policy_id, owner.as_bytes())
    }

    fn remove_autorag_owner(&self, policy_id: &str) -> Result<()> {
        self.delete_record(KIND_AUTORAG_OWNER, policy_id)
    }

    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>> {
        let mut map = BTreeMap::new();
        for (vol_id, raw) in self.list_records(KIND_VOLUME_OWNER)? {
            if let Ok(meta) = serde_json::from_slice::<VolumeOwnerMeta>(&raw) {
                map.insert(vol_id, meta);
            }
        }
        Ok(map)
    }

    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        let Some(raw) = self.get_record(KIND_VOLUME_OWNER, volume_id)? else {
            return Ok(None);
        };
        Ok(serde_json::from_slice::<VolumeOwnerMeta>(&raw).ok())
    }

    #[cfg(test)]
    fn save_volume_meta(&self, volume_id: &str, meta: &VolumeOwnerMeta) -> Result<()> {
        let bytes = serde_json::to_vec(meta).map_err(model::Error::backend)?;
        self.put_record(KIND_VOLUME_OWNER, volume_id, &bytes)
    }
}

/// Fail-closed User Space metadata backend used when no durable table client is configured.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct UnavailableUserStateBackend;

#[cfg(test)]
impl UserStateBackend for UnavailableUserStateBackend {
    #[cfg(test)]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        Err(controller_unavailable())
    }

    fn save_table_owner(&self, _table: &str, _owner: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_table_owner(&self, _table: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn load_branch_owners(&self) -> Result<BTreeMap<String, String>> {
        Err(controller_unavailable())
    }

    fn save_branch_owner(&self, _branch_id: &str, _owner: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_branch_owner(&self, _branch_id: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>> {
        Err(controller_unavailable())
    }

    fn save_autorag_owner(&self, _policy_id: &str, _owner: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_autorag_owner(&self, _policy_id: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>> {
        Err(controller_unavailable())
    }

    fn find_volume_meta(&self, _volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        Err(controller_unavailable())
    }

    #[cfg(test)]
    fn save_volume_meta(&self, _volume_id: &str, _meta: &VolumeOwnerMeta) -> Result<()> {
        Err(controller_unavailable())
    }
}

#[cfg(test)]
#[derive(Default)]
struct InMemoryUserState {
    table_owners: BTreeMap<String, String>,
    branch_owners: BTreeMap<String, String>,
    autorag_owners: BTreeMap<String, String>,
    volume_meta: BTreeMap<String, VolumeOwnerMeta>,
}

/// Test-only in-memory User Space metadata backend.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct InMemoryUserStateBackend {
    state: parking_lot::Mutex<InMemoryUserState>,
}

#[cfg(test)]
impl UserStateBackend for InMemoryUserStateBackend {
    #[cfg(test)]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.state.lock().table_owners.clone())
    }

    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.state
            .lock()
            .table_owners
            .insert(table.to_owned(), owner.to_owned());
        Ok(())
    }

    fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.state.lock().table_owners.remove(table);
        Ok(())
    }

    fn load_branch_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.state.lock().branch_owners.clone())
    }

    fn save_branch_owner(&self, branch_id: &str, owner: &str) -> Result<()> {
        self.state
            .lock()
            .branch_owners
            .insert(branch_id.to_owned(), owner.to_owned());
        Ok(())
    }

    fn remove_branch_owner(&self, branch_id: &str) -> Result<()> {
        self.state.lock().branch_owners.remove(branch_id);
        Ok(())
    }

    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.state.lock().autorag_owners.clone())
    }

    fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> Result<()> {
        self.state
            .lock()
            .autorag_owners
            .insert(policy_id.to_owned(), owner.to_owned());
        Ok(())
    }

    fn remove_autorag_owner(&self, policy_id: &str) -> Result<()> {
        self.state.lock().autorag_owners.remove(policy_id);
        Ok(())
    }

    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>> {
        Ok(self.state.lock().volume_meta.clone())
    }

    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        Ok(self.state.lock().volume_meta.get(volume_id).cloned())
    }

    fn save_volume_meta(&self, volume_id: &str, meta: &VolumeOwnerMeta) -> Result<()> {
        self.state
            .lock()
            .volume_meta
            .insert(volume_id.to_owned(), meta.clone());
        Ok(())
    }
}
