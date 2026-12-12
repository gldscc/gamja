//! Deployment state port and lease-fenced write-ahead journal types.

use crate::engine::error::StateError;
use crate::engine::types::{
    DeletionPolicy, DependencyBinding, Digest, PhysicalId, PhysicalName, ReplaceStrategy,
    ResourceAddr, ResourceNode,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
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

/// Exclusive deployment lease token guarding journal, commit and driver mutations.
/// Tokens must be unique across acquisitions of the same deployment, including after restart.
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
    Update {
        id: PhysicalId,
    },
    Replace {
        old: InventoryItem,
        strategy: ReplaceStrategy,
    },
    Delete {
        id: PhysicalId,
    },
    Orphan,
    Adopt {
        id: PhysicalId,
    },
}

/// One unresolved write-ahead journal entry persisted before a driver mutation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Pending {
    pub addr: ResourceAddr,
    pub op: PendingOp,
    pub physical: PhysicalName,
    pub desired_digest: Digest,
    pub desired: Value,
    /// Idempotency identity of the journaled mutation, not of the incoming specification.
    pub operation_id: Digest,
    pub deletion: DeletionPolicy,
    pub deps: Vec<ResourceAddr>,
    pub bindings: Vec<DependencyBinding>,
}

impl Pending {
    pub(crate) fn node(&self) -> ResourceNode {
        ResourceNode {
            addr: self.addr.clone(),
            physical: self.physical.clone(),
            desired: self.desired.clone(),
            desired_digest: self.desired_digest.clone(),
            deletion: self.deletion,
            deps: self.deps.clone(),
            adopt: false,
        }
    }

    pub(crate) fn item(&self, id: PhysicalId) -> InventoryItem {
        InventoryItem {
            id,
            digest: self.desired_digest.clone(),
            physical: self.physical.clone(),
            deletion: self.deletion,
            deps: self.deps.clone(),
            bindings: self.bindings.clone(),
        }
    }
}

/// Durable inventory metadata recorded for each resource owned by a stack deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InventoryItem {
    pub id: PhysicalId,
    pub digest: Digest,
    pub physical: PhysicalName,
    pub deletion: DeletionPolicy,
    pub deps: Vec<ResourceAddr>,
    pub bindings: Vec<DependencyBinding>,
}

impl InventoryItem {
    pub(crate) fn committed(self, addr: ResourceAddr) -> JournalEntry {
        JournalEntry::Committed {
            addr,
            id: self.id,
            digest: self.digest,
            physical: self.physical,
            deletion: self.deletion,
            deps: self.deps,
            bindings: self.bindings,
        }
    }

    pub(crate) fn probe(&self, addr: ResourceAddr) -> ResourceNode {
        ResourceNode {
            addr,
            physical: self.physical.clone(),
            desired: Value::Null,
            desired_digest: self.digest.clone(),
            deps: self.deps.clone(),
            deletion: self.deletion,
            adopt: false,
        }
    }
}

/// An old physical resource awaiting dependency-safe cleanup after its successor exists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Retirement {
    pub addr: ResourceAddr,
    pub old: InventoryItem,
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
        bindings: Vec<DependencyBinding>,
    },
    Removed {
        addr: ResourceAddr,
    },
    /// Atomically publish the new inventory identity and retain the superseded physical identity.
    ReplacementCreated {
        addr: ResourceAddr,
        item: InventoryItem,
        old: InventoryItem,
    },
    Retired {
        addr: ResourceAddr,
        id: PhysicalId,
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
    pub retiring: Vec<Retirement>,
}

impl DeploymentRecord {
    /// Canonical journal transition, used both by state stores and read-only recovery projection.
    pub fn apply_journal(&mut self, entry: JournalEntry) -> Result<(), StateError> {
        match entry {
            JournalEntry::Pending(pending) => {
                self.pending.retain(|p| p.addr != pending.addr);
                self.pending.push(pending);
                self.pending.sort_by(|a, b| a.addr.cmp(&b.addr));
            }
            JournalEntry::Committed {
                addr,
                id,
                digest,
                physical,
                deletion,
                deps,
                bindings,
            } => {
                self.check_identity(&addr, &id)?;
                self.pending.retain(|p| p.addr != addr);
                self.inventory.insert(
                    addr,
                    InventoryItem {
                        id,
                        digest,
                        physical,
                        deletion,
                        deps,
                        bindings,
                    },
                );
            }
            JournalEntry::Removed { addr } => {
                self.pending.retain(|p| p.addr != addr);
                self.inventory.remove(&addr);
            }
            JournalEntry::ReplacementCreated { addr, item, old } => {
                self.check_identity(&addr, &item.id)?;
                self.check_identity(&addr, &old.id)?;
                if item.id == old.id {
                    return Err(StateError::PhysicalOwnershipConflict {
                        addr: addr.clone(),
                        other: addr,
                        id: item.id,
                    });
                }
                self.pending.retain(|p| p.addr != addr);
                self.inventory.insert(addr.clone(), item);
                self.retiring.push(Retirement { addr, old });
                self.retiring
                    .sort_by(|a, b| a.addr.cmp(&b.addr).then_with(|| a.old.id.cmp(&b.old.id)));
            }
            JournalEntry::Retired { addr, id } => {
                self.retiring.retain(|r| r.addr != addr || r.old.id != id);
            }
        }
        Ok(())
    }

    fn check_identity(&self, addr: &ResourceAddr, id: &PhysicalId) -> Result<(), StateError> {
        // A normal commit may update its own current inventory item, but cannot claim
        // anyone else's physical identity or reuse a superseded identity awaiting cleanup.
        let other = self
            .inventory
            .iter()
            .find(|(other, item)| *other != addr && other.kind == addr.kind && item.id == *id)
            .map(|(other, _)| other)
            .or_else(|| {
                self.retiring
                    .iter()
                    .find(|r| r.addr.kind == addr.kind && r.old.id == *id)
                    .map(|r| &r.addr)
            });
        if let Some(other) = other {
            return Err(StateError::PhysicalOwnershipConflict {
                addr: addr.clone(),
                other: other.clone(),
                id: id.clone(),
            });
        }
        Ok(())
    }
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

    /// Extends an active lease held by the caller without changing its fencing token,
    /// or returns [`StateError::LeaseLost`].
    async fn renew_lease(
        &self,
        target: &StackTarget,
        lease: &Lease,
        ttl: Duration,
    ) -> Result<Lease, StateError>;

    /// Releases an active lease if still owned by `lease`.
    async fn release_lease(&self, target: &StackTarget, lease: &Lease) -> Result<(), StateError>;

    /// Checks the current authoritative lease without writing state. This is a pre-dispatch
    /// checkpoint; a driver must additionally enforce the lease at remote mutation commit.
    async fn check_lease(&self, target: &StackTarget, lease: &Lease) -> Result<(), StateError>;

    /// Applies one lease-fenced write-ahead journal entry to the target's deployment record
    /// atomically, using the canonical `DeploymentRecord::apply_journal` transition.
    async fn journal(
        &self,
        target: &StackTarget,
        lease: &Lease,
        entry: JournalEntry,
    ) -> Result<(), StateError>;

    /// Finalizes a generation after all mutations have settled (`pending` and `retiring` must be empty).
    async fn commit(
        &self,
        target: &StackTarget,
        lease: &Lease,
        generation: u64,
        spec_digest: &Digest,
    ) -> Result<DeploymentRecord, StateError>;
}
