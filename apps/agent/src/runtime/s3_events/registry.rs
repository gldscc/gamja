//! Lock-free per-bucket S3 object-event subscriber registry (`_gamja.s3.notifications` + Auto-RAG).
//!
//! Serves two roles:
//! 1. Commit-time fast path (`S3EventSubscriberLookup::has_subscribers`): `O(1)` lock-free check
//!    so unsubscribed buckets write zero `\x82s3evt/` keys on object mutations.
//! 2. Dispatcher-time lookup: supplies each live bucket's name, live instance ID, function
//!    notification rules, and enabled Auto-RAG policy prefixes without scanning platform tables.

use crate::{catalog::Catalog, table_runtime::AgentAutoRagRpc};
use arc_swap::ArcSwap;
use contracts::{
    containers::{Directory, Kind},
    s3_events::{BucketNotificationConfig, FunctionNotificationRule, S3EventSubscriberLookup},
    table::{
        AttributeValue, GetItemReq, KeyScalar, PlatformTableClient, TableId, TableKey,
        platform_specs::S3_NOTIFICATIONS_TABLE,
    },
};
use model::{DatasetId, Result};
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

/// Active subscriber configuration for one live S3 bucket dataset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketSubscriberConfig {
    pub dataset: DatasetId,
    pub bucket_name: Arc<str>,
    /// `<dataset>:<revision>` binding checked against `BucketOwnerRecord` and `rule.bucket_generation`.
    pub live_id: String,
    pub function_rules: Vec<FunctionNotificationRule>,
    pub auto_rag_prefixes: Vec<String>,
}

impl BucketSubscriberConfig {
    pub fn has_any_subscriber(&self) -> bool {
        !self.function_rules.is_empty() || !self.auto_rag_prefixes.is_empty()
    }

    pub fn matches_auto_rag_key(&self, key: &str) -> bool {
        self.auto_rag_prefixes
            .iter()
            .any(|prefix| key.starts_with(prefix))
    }
}

#[derive(Default)]
struct RegistrySnapshot {
    subscribed_names: HashMap<DatasetId, Arc<str>>,
    by_bucket: HashMap<String, BucketSubscriberConfig>,
}

/// Lightweight lock-free commit-time lookup handle with zero back-references to routers/shards
/// (prevents `Arc` reference cycles during `AgentNode::shutdown()`).
pub struct S3EventSubscriberLookupView {
    snapshot: Arc<ArcSwap<RegistrySnapshot>>,
}

impl S3EventSubscriberLookup for S3EventSubscriberLookupView {
    fn subscribed_bucket_name(&self, dataset: DatasetId) -> Option<Arc<str>> {
        self.snapshot.load().subscribed_names.get(&dataset).cloned()
    }

    fn current_principal(&self) -> Option<String> {
        contracts::shield::current_caller_principal()
    }
}

/// Lock-free cached view of live buckets with active S3 function or Auto-RAG subscribers.
pub struct S3EventSubscriberRegistry {
    catalog: Arc<Catalog>,
    tables: PlatformTableClient,
    auto_rag: Arc<AgentAutoRagRpc>,
    snapshot: Arc<ArcSwap<RegistrySnapshot>>,
}

impl S3EventSubscriberRegistry {
    pub fn new(
        catalog: Arc<Catalog>,
        tables: PlatformTableClient,
        auto_rag: Arc<AgentAutoRagRpc>,
    ) -> Self {
        Self {
            catalog,
            tables,
            auto_rag,
            snapshot: Arc::new(ArcSwap::from_pointee(RegistrySnapshot::default())),
        }
    }

    /// Return an acyclic commit-time lookup handle suitable for attachment to every shard's
    /// `MetadataStore`.
    pub fn lookup_view(&self) -> Arc<dyn S3EventSubscriberLookup> {
        Arc::new(S3EventSubscriberLookupView {
            snapshot: Arc::clone(&self.snapshot),
        })
    }

    /// Refresh the cached subscriber snapshot from `Catalog`, `_gamja.s3.notifications` (via
    /// O(1) `TablePort::get_item` per live bucket), and enabled Auto-RAG policies.
    pub fn refresh(&self) -> Result<()> {
        let buckets = self.catalog.containers(Kind::Bucket)?;
        let notif_table_id = self.tables.resolve_readonly(S3_NOTIFICATIONS_TABLE)?;
        let auto_rag_by_bucket = self.load_enabled_auto_rag_prefixes()?;

        let mut subscribed_names = HashMap::new();
        let mut by_bucket = HashMap::with_capacity(buckets.len());

        for bucket in buckets {
            let dataset = DatasetId(bucket.dataset);
            let live_id = format!("{}:{}", bucket.dataset, bucket.revision);
            let function_rules = match notif_table_id {
                Some(table_id) => self.load_bucket_function_rules(table_id, &bucket.name)?,
                None => Vec::new(),
            };
            let auto_rag_prefixes = auto_rag_by_bucket
                .get(&bucket.name)
                .cloned()
                .unwrap_or_default();
            let bucket_name: Arc<str> = Arc::from(bucket.name.as_str());
            let cfg = BucketSubscriberConfig {
                dataset,
                bucket_name: Arc::clone(&bucket_name),
                live_id,
                function_rules,
                auto_rag_prefixes,
            };
            if cfg.has_any_subscriber() {
                subscribed_names.insert(dataset, bucket_name);
            }
            by_bucket.insert(bucket.name, cfg);
        }

        self.snapshot.store(Arc::new(RegistrySnapshot {
            subscribed_names,
            by_bucket,
        }));
        Ok(())
    }

    /// Look up the current bucket metadata and subscriber config for `bucket`.
    pub fn bucket_config(&self, bucket: &str) -> Option<BucketSubscriberConfig> {
        self.snapshot.load().by_bucket.get(bucket).cloned()
    }

    fn load_bucket_function_rules(
        &self,
        table_id: TableId,
        bucket: &str,
    ) -> Result<Vec<FunctionNotificationRule>> {
        let resp = self.tables.tables().get_item(&GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(bucket.to_owned()),
                sk: None,
            },
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        let Some(item) = resp.item else {
            return Ok(Vec::new());
        };
        let Some(AttributeValue::S(json)) = item.get("config_json") else {
            return Ok(Vec::new());
        };
        match serde_json::from_str::<BucketNotificationConfig>(json) {
            Ok(cfg) => Ok(cfg.function_configurations),
            Err(err) => {
                model::log::warn(
                    "gamja-agent",
                    "ignoring corrupted bucket notification JSON in subscriber registry",
                    &[
                        model::log::Field::str("bucket", bucket),
                        model::log::Field::display("error", &err),
                    ],
                );
                Ok(Vec::new())
            }
        }
    }

    fn load_enabled_auto_rag_prefixes(&self) -> Result<HashMap<String, Vec<String>>> {
        self.auto_rag.enabled_policy_prefixes()
    }
}
