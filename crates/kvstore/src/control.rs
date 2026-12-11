//! Single-authority KVStore cluster control store backed by `_gamja.kvstore.clusters`.
//!
//! Both the Gamja native `/v1/kvstore/clusters` JSON API and the AWS ElastiCache
//! compatibility adapter delegate all cluster lifecycle and tag operations here.

use contracts::table::{
    AttributeValue, ConditionExpr, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar,
    PutItemReq, QueryReq, ReturnValues, TableId, TableKey, TablePort, validate_item,
};
use model::{Error, ErrorKind, Result, time::Clock};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

pub const DEFAULT_KVSTORE_PORT: u16 = 6379;
pub const CLUSTER_STATUS_AVAILABLE: &str = "available";
pub const CANONICAL_ENGINE: &str = "kvstore";
pub const AWS_WIRE_ENGINE: &str = "valkey";
pub const MAX_CLUSTER_TAGS: usize = 50;
pub const MAX_TAG_KEY_LEN: usize = 128;
pub const MAX_TAG_VALUE_LEN: usize = 256;
pub const MAX_CLUSTER_ID_LEN: usize = 63;
pub const MAX_NAMESPACE_LEN: usize = 128;
pub const MAX_ENDPOINT_HOST_LEN: usize = 255;
pub const MAX_LIST_CLUSTERS_LIMIT: usize = 100;

const ATTR_PK: &str = "pk";
const ATTR_SK: &str = "sk";
const ATTR_STATUS: &str = "status";
const ATTR_ENGINE: &str = "engine";
const ATTR_ENDPOINT_HOST: &str = "endpoint_host";
const ATTR_ENDPOINT_PORT: &str = "endpoint_port";
const ATTR_TLS_ENABLED: &str = "tls_enabled";
const ATTR_CREATED_AT_SECS: &str = "created_at_secs";
const ATTR_TAGS: &str = "tags";

/// Canonical cluster metadata record stored in `_gamja.kvstore.clusters`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KvstoreClusterRecord {
    pub namespace: String,
    pub cluster_id: String,
    pub status: String,
    pub engine: String,
    pub endpoint_host: String,
    pub endpoint_port: u16,
    pub tls_enabled: bool,
    pub created_at_secs: u64,
    pub tags: BTreeMap<String, String>,
}

impl KvstoreClusterRecord {
    pub const fn aws_wire_engine(&self) -> &'static str {
        AWS_WIRE_ENGINE
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateClusterInput {
    pub namespace: String,
    pub cluster_id: String,
    pub engine: Option<String>,
    pub endpoint_host: String,
    pub endpoint_port: Option<u16>,
    pub tls_enabled: bool,
    pub tags: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModifyClusterInput {
    pub namespace: String,
    pub cluster_id: String,
    pub endpoint_host: Option<String>,
    pub endpoint_port: Option<u16>,
    pub tls_enabled: Option<bool>,
    pub tags: Option<BTreeMap<String, String>>,
}

/// Single-authority cluster catalog store over `_gamja.kvstore.clusters` (`TablePort`).
pub struct KvstoreControlStore {
    table_id: TableId,
    table: Arc<dyn TablePort>,
    clock: Arc<dyn Clock>,
}

impl KvstoreControlStore {
    pub fn new(table_id: TableId, table: Arc<dyn TablePort>, clock: Arc<dyn Clock>) -> Self {
        Self {
            table_id,
            table,
            clock,
        }
    }

    pub fn create_cluster(&self, input: CreateClusterInput) -> Result<KvstoreClusterRecord> {
        validate_namespace(&input.namespace)?;
        validate_cluster_id(&input.cluster_id)?;
        let engine = normalize_engine(input.engine.as_deref())?;
        let endpoint_host = validate_endpoint_host(&input.endpoint_host)?;
        let endpoint_port = validate_port(input.endpoint_port.unwrap_or(DEFAULT_KVSTORE_PORT))?;
        validate_tags(&input.tags)?;

        let record = KvstoreClusterRecord {
            namespace: input.namespace,
            cluster_id: input.cluster_id,
            status: CLUSTER_STATUS_AVAILABLE.to_owned(),
            engine,
            endpoint_host,
            endpoint_port,
            tls_enabled: input.tls_enabled,
            created_at_secs: self.clock.now_secs(),
            tags: input.tags,
        };
        let item = record_to_item(&record);
        validate_item(&item)?;
        self.table
            .put_item(&PutItemReq {
                table_id: self.table_id,
                item,
                condition: Some(cond_expr("attribute_not_exists(pk)")),
                return_values: ReturnValues::None,
            })
            .map_err(|err| {
                if err.kind() == ErrorKind::Conflict {
                    Error::Conflict("KVStore cluster already exists".into())
                } else {
                    err
                }
            })?;
        Ok(record)
    }

    pub fn get_cluster(
        &self,
        namespace: &str,
        cluster_id: &str,
    ) -> Result<Option<KvstoreClusterRecord>> {
        validate_namespace(namespace)?;
        validate_cluster_id(cluster_id)?;
        let resp = self.table.get_item(&GetItemReq {
            table_id: self.table_id,
            key: cluster_key(namespace, cluster_id),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        resp.item.map(item_to_record).transpose()
    }

    pub fn list_clusters(
        &self,
        namespace: &str,
        limit: Option<usize>,
    ) -> Result<Vec<KvstoreClusterRecord>> {
        validate_namespace(namespace)?;
        let capped = limit
            .unwrap_or(MAX_LIST_CLUSTERS_LIMIT)
            .clamp(1, MAX_LIST_CLUSTERS_LIMIT);
        let resp = self.table.query(&QueryReq {
            table_id: self.table_id,
            index_name: None,
            key_condition: KeyCondition {
                expression: format!("{ATTR_PK} = :pk"),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":pk".to_owned(),
                    AttributeValue::S(namespace.to_owned()),
                )]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: true,
            scan_index_forward: true,
            limit: capped,
            exclusive_start_key: None,
        })?;
        resp.items.into_iter().map(item_to_record).collect()
    }

    pub fn modify_cluster(&self, input: ModifyClusterInput) -> Result<KvstoreClusterRecord> {
        let mut record = self
            .get_cluster(&input.namespace, &input.cluster_id)?
            .ok_or(Error::NotFound)?;
        if let Some(host) = input.endpoint_host {
            record.endpoint_host = validate_endpoint_host(&host)?;
        }
        if let Some(port) = input.endpoint_port {
            record.endpoint_port = validate_port(port)?;
        }
        if let Some(tls) = input.tls_enabled {
            record.tls_enabled = tls;
        }
        if let Some(tags) = input.tags {
            validate_tags(&tags)?;
            record.tags = tags;
        }
        self.put_existing(&record)?;
        Ok(record)
    }

    pub fn delete_cluster(
        &self,
        namespace: &str,
        cluster_id: &str,
    ) -> Result<KvstoreClusterRecord> {
        validate_namespace(namespace)?;
        validate_cluster_id(cluster_id)?;
        let resp = self
            .table
            .delete_item(&DeleteItemReq {
                table_id: self.table_id,
                key: cluster_key(namespace, cluster_id),
                condition: Some(cond_expr("attribute_exists(pk)")),
                return_values: ReturnValues::AllOld,
            })
            .map_err(|err| {
                if err.kind() == ErrorKind::Conflict {
                    Error::NotFound
                } else {
                    err
                }
            })?;
        item_to_record(resp.attributes.ok_or(Error::NotFound)?)
    }

    pub fn add_tags(
        &self,
        namespace: &str,
        cluster_id: &str,
        tags: BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, String>> {
        validate_tags(&tags)?;
        let mut record = self
            .get_cluster(namespace, cluster_id)?
            .ok_or(Error::NotFound)?;
        record.tags.extend(tags);
        validate_tags(&record.tags)?;
        self.put_existing(&record)?;
        Ok(record.tags)
    }

    pub fn remove_tags(
        &self,
        namespace: &str,
        cluster_id: &str,
        tag_keys: &[String],
    ) -> Result<BTreeMap<String, String>> {
        let mut record = self
            .get_cluster(namespace, cluster_id)?
            .ok_or(Error::NotFound)?;
        for key in tag_keys {
            validate_tag_key(key)?;
            record.tags.remove(key);
        }
        self.put_existing(&record)?;
        Ok(record.tags)
    }

    pub fn list_tags(&self, namespace: &str, cluster_id: &str) -> Result<BTreeMap<String, String>> {
        Ok(self
            .get_cluster(namespace, cluster_id)?
            .ok_or(Error::NotFound)?
            .tags)
    }

    fn put_existing(&self, record: &KvstoreClusterRecord) -> Result<()> {
        let item = record_to_item(record);
        validate_item(&item)?;
        self.table
            .put_item(&PutItemReq {
                table_id: self.table_id,
                item,
                condition: Some(cond_expr("attribute_exists(pk)")),
                return_values: ReturnValues::None,
            })
            .map_err(|err| {
                if err.kind() == ErrorKind::Conflict {
                    Error::NotFound
                } else {
                    err
                }
            })?;
        Ok(())
    }
}

pub fn validate_cluster_id(cluster_id: &str) -> Result<()> {
    let valid = !cluster_id.is_empty()
        && cluster_id.len() <= MAX_CLUSTER_ID_LEN
        && !cluster_id.starts_with("__")
        && cluster_id
            .as_bytes()
            .first()
            .is_some_and(u8::is_ascii_alphanumeric)
        && cluster_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    if !valid {
        return Err(Error::InvalidArgument(
            "cluster_id must be 1..=63 ASCII alphanumeric, '-' or '_' chars".into(),
        ));
    }
    Ok(())
}

pub fn validate_namespace(namespace: &str) -> Result<()> {
    if namespace.is_empty()
        || namespace.len() > MAX_NAMESPACE_LEN
        || namespace.contains(':')
        || namespace.contains('/')
        || namespace.contains("..")
        || namespace.starts_with("__")
    {
        return Err(Error::InvalidArgument("invalid namespace".into()));
    }
    Ok(())
}

pub fn validate_tags(tags: &BTreeMap<String, String>) -> Result<()> {
    if tags.len() > MAX_CLUSTER_TAGS {
        return Err(Error::InvalidArgument(
            format!("cluster tags exceed maximum of {MAX_CLUSTER_TAGS}").into(),
        ));
    }
    for (k, v) in tags {
        validate_tag_key(k)?;
        if v.len() > MAX_TAG_VALUE_LEN {
            return Err(Error::InvalidArgument(
                format!("tag value exceeds {MAX_TAG_VALUE_LEN} bytes").into(),
            ));
        }
    }
    Ok(())
}

fn validate_tag_key(key: &str) -> Result<()> {
    if key.is_empty() || key.len() > MAX_TAG_KEY_LEN || key.starts_with("__") {
        return Err(Error::InvalidArgument(
            format!("tag key must be 1..={MAX_TAG_KEY_LEN} bytes and not start with '__'").into(),
        ));
    }
    Ok(())
}

fn normalize_engine(raw: Option<&str>) -> Result<String> {
    match raw.map(str::trim) {
        None | Some("") | Some("kvstore") | Some("valkey") | Some("redis") => {
            Ok(CANONICAL_ENGINE.to_owned())
        }
        Some(other) => Err(Error::InvalidArgument(
            format!("unsupported engine '{other}'; expected 'kvstore' or 'valkey'").into(),
        )),
    }
}

fn validate_endpoint_host(host: &str) -> Result<String> {
    let trimmed = host.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_ENDPOINT_HOST_LEN
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(Error::InvalidArgument("invalid endpoint_host".into()));
    }
    Ok(trimmed.to_owned())
}

fn validate_port(port: u16) -> Result<u16> {
    if port == 0 {
        return Err(Error::InvalidArgument(
            "endpoint_port must be non-zero".into(),
        ));
    }
    Ok(port)
}

fn cluster_key(namespace: &str, cluster_id: &str) -> TableKey {
    TableKey {
        pk: KeyScalar::String(namespace.to_owned()),
        sk: Some(KeyScalar::String(cluster_id.to_owned())),
    }
}

fn cond_expr(expression: &str) -> ConditionExpr {
    ConditionExpr {
        expression: expression.to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

fn record_to_item(r: &KvstoreClusterRecord) -> Item {
    let tags = r
        .tags
        .iter()
        .map(|(k, v)| (k.clone(), AttributeValue::S(v.clone())))
        .collect();
    Item::from([
        (ATTR_PK.to_owned(), AttributeValue::S(r.namespace.clone())),
        (ATTR_SK.to_owned(), AttributeValue::S(r.cluster_id.clone())),
        (ATTR_STATUS.to_owned(), AttributeValue::S(r.status.clone())),
        (ATTR_ENGINE.to_owned(), AttributeValue::S(r.engine.clone())),
        (
            ATTR_ENDPOINT_HOST.to_owned(),
            AttributeValue::S(r.endpoint_host.clone()),
        ),
        (
            ATTR_ENDPOINT_PORT.to_owned(),
            AttributeValue::N(r.endpoint_port.to_string()),
        ),
        (
            ATTR_TLS_ENABLED.to_owned(),
            AttributeValue::Bool(r.tls_enabled),
        ),
        (
            ATTR_CREATED_AT_SECS.to_owned(),
            AttributeValue::N(r.created_at_secs.to_string()),
        ),
        (ATTR_TAGS.to_owned(), AttributeValue::M(tags)),
    ])
}

fn item_to_record(item: Item) -> Result<KvstoreClusterRecord> {
    let get_s = |k: &str| match item.get(k) {
        Some(AttributeValue::S(v)) => Ok(v.clone()),
        _ => Err(Error::Corruption(
            format!("missing string attribute '{k}'").into(),
        )),
    };
    let get_u64 = |k: &str| match item.get(k) {
        Some(AttributeValue::N(raw)) => raw
            .parse::<u64>()
            .map_err(|_| Error::Corruption(format!("invalid numeric attribute '{k}'").into())),
        _ => Err(Error::Corruption(
            format!("missing numeric attribute '{k}'").into(),
        )),
    };
    let endpoint_port = u16::try_from(get_u64(ATTR_ENDPOINT_PORT)?)
        .map_err(|_| Error::Corruption("endpoint_port out of u16 range".into()))?;
    let Some(AttributeValue::Bool(tls_enabled)) = item.get(ATTR_TLS_ENABLED) else {
        return Err(Error::Corruption(
            "missing boolean attribute 'tls_enabled'".into(),
        ));
    };
    let tags = match item.get(ATTR_TAGS) {
        Some(AttributeValue::M(map)) => map
            .iter()
            .map(|(k, v)| match v {
                AttributeValue::S(s) => Ok((k.clone(), s.clone())),
                _ => Err(Error::Corruption("invalid non-string tag value".into())),
            })
            .collect::<Result<BTreeMap<_, _>>>()?,
        None => BTreeMap::new(),
        _ => return Err(Error::Corruption("invalid tags attribute".into())),
    };
    Ok(KvstoreClusterRecord {
        namespace: get_s(ATTR_PK)?,
        cluster_id: get_s(ATTR_SK)?,
        status: get_s(ATTR_STATUS)?,
        engine: get_s(ATTR_ENGINE)?,
        endpoint_host: get_s(ATTR_ENDPOINT_HOST)?,
        endpoint_port,
        tls_enabled: *tls_enabled,
        created_at_secs: get_u64(ATTR_CREATED_AT_SECS)?,
        tags,
    })
}
