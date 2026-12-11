//! Deployment state port and lease-fenced write-ahead journal types.

use crate::engine::error::StateError;
use crate::engine::types::{
    DeletionPolicy, Digest, PhysicalId, PhysicalName, ReplaceStrategy, ResourceAddr,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

/// Deployment target coordinate `(account, stack, target)` identifying one state record & lease.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StackTarget {
    pub account: String,
    pub stack: String,
    pub target: String,
}

impl StackTarget {
    pub fn new(
        account: impl Into<String>,
        stack: impl Into<String>,
        target: impl Into<String>,
    ) -> Self {
        Self {
            account: account.into(),
            stack: stack.into(),
            target: target.into(),
        }
    }
}

impl fmt::Display for StackTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}/{}", self.account, self.stack, self.target)
    }
}

/// Exclusive deployment lease token guarding journal and commit mutations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Lease {
    pub token: String,
    pub holder: String,
    pub expires_at_ms: u64,
}

/// Kind of in-flight driver mutation recorded in the crash-resume journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "camelCase")]
pub enum PendingOp {
    Create,
    Update,
    Replace {
        old_id: PhysicalId,
        new_id: Option<PhysicalId>,
        strategy: ReplaceStrategy,
    },
    Delete {
        id: PhysicalId,
    },
    Orphan,
    Adopt,
}

/// One unresolved write-ahead journal entry persisted before a driver mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    pub addr: ResourceAddr,
    pub op: PendingOp,
    pub physical: PhysicalName,
    pub desired_digest: Digest,
    pub deletion: DeletionPolicy,
    #[serde(default)]
    pub deps: Vec<ResourceAddr>,
}

impl Pending {
    /// Returns `true` when this pending operation establishes or presupposes ownership
    /// of a live resource for `addr`.
    pub fn implies_ownership(&self) -> bool {
        matches!(
            self.op,
            PendingOp::Create | PendingOp::Update | PendingOp::Replace { .. } | PendingOp::Adopt
        )
    }

    /// Returns the newly created ID recorded during a two-phase replace, if any.
    pub fn replacement_new_id(&self) -> Option<&PhysicalId> {
        match &self.op {
            PendingOp::Replace { new_id, .. } => new_id.as_ref(),
            _ => None,
        }
    }
}

/// Durable inventory metadata recorded for each resource owned by a stack deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InventoryItem {
    pub id: PhysicalId,
    pub digest: Digest,
    #[serde(default)]
    pub physical: PhysicalName,
    pub deletion: DeletionPolicy,
    #[serde(default)]
    pub deps: Vec<ResourceAddr>,
}

/// Write-ahead journal mutation applied atomically to a [`DeploymentRecord`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "entry", rename_all = "camelCase")]
pub enum JournalEntry {
    Pending(Pending),
    Committed {
        addr: ResourceAddr,
        id: PhysicalId,
        digest: Digest,
        physical: PhysicalName,
        deletion: DeletionPolicy,
        deps: Vec<ResourceAddr>,
    },
    Removed {
        addr: ResourceAddr,
    },
}

/// Persisted deployment record for one [`StackTarget`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeploymentRecord {
    pub generation: u64,
    pub spec_digest: Digest,
    pub applied_digest: Digest,
    #[serde(with = "inventory_serde")]
    pub inventory: BTreeMap<ResourceAddr, InventoryItem>,
    pub pending: Vec<Pending>,
}

mod inventory_serde {
    use super::{InventoryItem, ResourceAddr};
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;

    pub fn serialize<S>(
        map: &BTreeMap<ResourceAddr, InventoryItem>,
        serializer: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let keyed: BTreeMap<String, &InventoryItem> =
            map.iter().map(|(k, v)| (k.to_key(), v)).collect();
        keyed.serialize(serializer)
    }

    pub fn deserialize<'de, D>(
        deserializer: D,
    ) -> Result<BTreeMap<ResourceAddr, InventoryItem>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let keyed = BTreeMap::<String, InventoryItem>::deserialize(deserializer)?;
        let mut out = BTreeMap::new();
        for (raw_key, item) in keyed {
            let addr = ResourceAddr::parse_key(&raw_key).ok_or_else(|| {
                serde::de::Error::custom(format!("invalid inventory resource key `{raw_key}`"))
            })?;
            out.insert(addr, item);
        }
        Ok(out)
    }
}

/// Persistence and exclusive lease port for stack deployment records.
///
/// Implemented over `/stack/v1` in Phase S5 and in-memory in tests.
#[async_trait]
pub trait StackStatePort: Send + Sync {
    /// Loads the current deployment record (returning a zero-generation empty record if absent).
    async fn load(&self, target: &StackTarget) -> Result<DeploymentRecord, StateError>;

    /// Acquires an exclusive deployment lease for `ttl`, or returns [`StateError::StackBusy`]
    /// if another live holder currently owns it.
    async fn acquire_lease(
        &self,
        target: &StackTarget,
        holder: &str,
        ttl: Duration,
    ) -> Result<Lease, StateError>;

    /// Extends an active lease held by the caller, or returns [`StateError::LeaseLost`].
    async fn renew_lease(
        &self,
        target: &StackTarget,
        lease: &Lease,
        ttl: Duration,
    ) -> Result<Lease, StateError>;

    /// Releases an active lease if still owned by `lease`.
    async fn release_lease(&self, target: &StackTarget, lease: &Lease) -> Result<(), StateError>;

    /// Applies one lease-fenced write-ahead journal entry to the target's deployment record.
    async fn journal(
        &self,
        target: &StackTarget,
        lease: &Lease,
        entry: JournalEntry,
    ) -> Result<(), StateError>;

    /// Finalizes a generation after all mutations have settled (`pending` must be empty).
    async fn commit(
        &self,
        target: &StackTarget,
        lease: &Lease,
        generation: u64,
        spec_digest: &Digest,
    ) -> Result<DeploymentRecord, StateError>;
}
