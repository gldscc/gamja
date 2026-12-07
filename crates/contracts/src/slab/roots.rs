//! Unified hexagonal `ExtentRootVisitor` port for `SlabFabric` GC tracing and reverse-scrubbing.
//!
//! Every storage domain that references [`ExtentPtr`]s (`Objects`, `Files`, `Block`, `Branch`,
//! `Worm`, `Table`, `Rdb`, `Sqs`) implements [`ExtentRootVisitor`] so `OnlineGcEngine` and
//! reverse-scrubbing audit 100% of live slab extents without upward crate dependencies.

use super::ExtentPtr;
use model::Result;
use parking_lot::RwLock;
use std::sync::Arc;

/// Authoritative storage subsystem owning a traced live [`ExtentPtr`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ExtentRootDomain {
    Objects,
    Files,
    Block,
    Branch,
    Worm,
    Table,
    Rdb,
    Sqs,
}

impl ExtentRootDomain {
    /// Complete list of all 8 authoritative slab-owning domains.
    pub const ALL: [Self; 8] = [
        Self::Objects,
        Self::Files,
        Self::Block,
        Self::Branch,
        Self::Worm,
        Self::Table,
        Self::Rdb,
        Self::Sqs,
    ];

    /// Canonical lowercase label for logs, metrics, and audit reports.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Objects => "objects",
            Self::Files => "files",
            Self::Block => "block",
            Self::Branch => "branch",
            Self::Worm => "worm",
            Self::Table => "table",
            Self::Rdb => "rdb",
            Self::Sqs => "sqs",
        }
    }
}

/// A single live [`ExtentPtr`] reference discovered during GC root tracing or reverse-scrubbing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TracedExtentRoot {
    pub domain: ExtentRootDomain,
    pub ptr: ExtentPtr,
}

/// Sink receiving traced live [`ExtentPtr`] roots.
pub trait ExtentRootSink {
    fn visit_extent(&mut self, root: TracedExtentRoot) -> Result<()>;
}

impl<F> ExtentRootSink for F
where
    F: FnMut(TracedExtentRoot) -> Result<()>,
{
    fn visit_extent(&mut self, root: TracedExtentRoot) -> Result<()> {
        self(root)
    }
}

/// Hexagonal port implemented by every storage domain that holds live `SlabFabric` [`ExtentPtr`]s.
///
/// When `store_id` is `Some(id)`, visitors bound to specific `volume::Store` instances MUST
/// trace only roots belonging to `id` (returning `Ok(())` immediately if they do not own `id`).
/// When `store_id` is `None`, visitors trace across all stores they manage.
pub trait ExtentRootVisitor: Send + Sync {
    /// Storage domain reported for every traced root.
    fn domain(&self) -> ExtentRootDomain;

    /// Stream every live [`ExtentPtr`] owned by this domain into `sink`.
    fn visit_extent_roots(
        &self,
        store_id: Option<[u8; 16]>,
        sink: &mut dyn ExtentRootSink,
    ) -> Result<()>;
}

/// Thread-safe registry of [`ExtentRootVisitor`] adapters wired into `OnlineGcEngine`
/// and reverse-scrubbing audits.
#[derive(Default)]
pub struct ExtentRootRegistry {
    visitors: RwLock<Vec<Arc<dyn ExtentRootVisitor>>>,
}

impl ExtentRootRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a domain visitor.
    pub fn register(&self, visitor: Arc<dyn ExtentRootVisitor>) {
        self.visitors.write().push(visitor);
    }

    /// Snapshot currently registered visitors.
    pub fn snapshot(&self) -> Vec<Arc<dyn ExtentRootVisitor>> {
        self.visitors.read().clone()
    }

    /// Run all registered visitors (optionally scoped to `store_id`), streaming every live
    /// [`TracedExtentRoot`] into `sink` and returning total traced extents.
    pub fn visit_all(
        &self,
        store_id: Option<[u8; 16]>,
        sink: &mut dyn ExtentRootSink,
    ) -> Result<u64> {
        let visitors = self.snapshot();
        let mut count = 0u64;
        for visitor in &visitors {
            visitor.visit_extent_roots(store_id, &mut |root| {
                count = count.saturating_add(1);
                sink.visit_extent(root)
            })?;
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slab::{Codec, ContentId, SlabId};

    struct StaticVisitor {
        domain: ExtentRootDomain,
        store_id: [u8; 16],
        ptrs: Vec<ExtentPtr>,
    }

    impl ExtentRootVisitor for StaticVisitor {
        fn domain(&self) -> ExtentRootDomain {
            self.domain
        }

        fn visit_extent_roots(
            &self,
            store_id: Option<[u8; 16]>,
            sink: &mut dyn ExtentRootSink,
        ) -> Result<()> {
            if store_id.is_some_and(|id| id != self.store_id) {
                return Ok(());
            }
            for &ptr in &self.ptrs {
                sink.visit_extent(TracedExtentRoot {
                    domain: self.domain,
                    ptr,
                })?;
            }
            Ok(())
        }
    }

    #[test]
    fn registry_traces_all_domains_and_respects_store_filter() {
        let ptr_a = ExtentPtr {
            content_id: ContentId::from_bytes(b"table-root"),
            slab_id: SlabId(1),
            byte_offset: 0,
            stored_len: 10,
            raw_len: 10,
            codec: Codec::Raw,
            delta_base: None,
        };
        let ptr_b = ExtentPtr {
            content_id: ContentId::from_bytes(b"rdb-root"),
            slab_id: SlabId(2),
            byte_offset: 64,
            stored_len: 8,
            raw_len: 8,
            codec: Codec::Raw,
            delta_base: None,
        };
        let reg = ExtentRootRegistry::new();
        reg.register(Arc::new(StaticVisitor {
            domain: ExtentRootDomain::Table,
            store_id: [1u8; 16],
            ptrs: vec![ptr_a],
        }));
        reg.register(Arc::new(StaticVisitor {
            domain: ExtentRootDomain::Rdb,
            store_id: [2u8; 16],
            ptrs: vec![ptr_b],
        }));

        let mut all = Vec::new();
        let n_all = reg
            .visit_all(None, &mut |r| {
                all.push(r);
                Ok(())
            })
            .unwrap();
        assert_eq!(n_all, 2);
        assert_eq!(all.len(), 2);

        let mut scoped = Vec::new();
        let n_scoped = reg
            .visit_all(Some([2u8; 16]), &mut |r| {
                scoped.push(r);
                Ok(())
            })
            .unwrap();
        assert_eq!(n_scoped, 1);
        assert_eq!(scoped[0].domain, ExtentRootDomain::Rdb);
        assert_eq!(scoped[0].ptr, ptr_b);
        assert_eq!(ExtentRootDomain::ALL.len(), 8);
    }
}
