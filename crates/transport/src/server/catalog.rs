//! Server handlers for `/v1/catalog` (`contracts::containers::{Directory, UploadActivity}`,
//! commands `80..=86`), with TTL-bounded server-side slot leases so crashed gateways
//! never pin container retirement indefinitely.

use super::{ResponseBody, ServerState, dispatch::RpcRequest, rbac, work};
use crate::{
    pki::PeerRole,
    wire::{Decoder, Encoder, catalog as cat_wire},
};
use contracts::containers::{Directory, UploadActivity};
use hyper::Response;
use model::{Error, Result, io::Class};
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

const MAX_ACTIVE_LEASES: usize = 1024;

struct ActiveLease {
    _guard: Box<dyn Send + Sync>,
    expires_at: Instant,
}

/// Server-owned TTL-bounded registry of remote [`Directory::enter`] guards.
pub(crate) struct LeaseTable {
    next_id: AtomicU64,
    leases: Mutex<BTreeMap<u64, ActiveLease>>,
}

impl Default for LeaseTable {
    fn default() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            leases: Mutex::new(BTreeMap::new()),
        }
    }
}

impl LeaseTable {
    pub(crate) fn prune_expired(&self) {
        let now = Instant::now();
        let mut table = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        table.retain(|_, lease| lease.expires_at > now);
    }

    fn insert(&self, guard: Box<dyn Send + Sync>, ttl: Duration) -> Result<u64> {
        let now = Instant::now();
        let mut table = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        table.retain(|_, lease| lease.expires_at > now);
        if table.len() >= MAX_ACTIVE_LEASES {
            return Err(Error::ResourceExhausted(
                "remote catalog lease table is full".into(),
            ));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        table.insert(
            id,
            ActiveLease {
                _guard: guard,
                expires_at: now + ttl,
            },
        );
        Ok(id)
    }

    fn release(&self, lease_id: u64) {
        let now = Instant::now();
        let mut table = self.leases.lock().unwrap_or_else(|e| e.into_inner());
        table.retain(|&id, lease| id != lease_id && lease.expires_at > now);
    }
}

pub(super) async fn handle(
    request: RpcRequest,
    role: Option<PeerRole>,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    let state_c = Arc::clone(state);
    work::message_class(request.into_body(), state, Class::Control, move |bytes| {
        let Some(cat_cfg) = &state_c.services.catalog else {
            return Err(Error::InvalidArgument("unknown RPC service path"));
        };
        dispatch(
            cat_cfg.directory.as_ref(),
            cat_cfg.upload_activity.as_deref(),
            state_c.catalog_leases.as_ref(),
            role,
            bytes,
        )
    })
    .await
}

fn dispatch(
    directory: &dyn Directory,
    upload_activity: Option<&dyn UploadActivity>,
    leases: &LeaseTable,
    role: Option<PeerRole>,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let (cmd, mut d) = Decoder::request(bytes)?;
    let mut enc = Encoder::response();
    match cmd {
        cat_wire::CMD_LIST => {
            let kind = cat_wire::decode_kind(&mut d)?;
            d.finish()?;
            let list = directory.containers(kind)?;
            if list.len() > cat_wire::MAX_CATALOG_CONTAINERS {
                return Err(Error::Corruption(
                    "catalog container list exceeds wire limit".into(),
                ));
            }
            enc.u32(list.len() as u32);
            for c in &list {
                cat_wire::encode_container(&mut enc, c)?;
            }
        }
        cat_wire::CMD_CREATE => {
            let req = cat_wire::decode_create(&mut d)?;
            d.finish()?;
            rbac::authorize_catalog_mutation(role, req.kind)?;
            let created = directory.create(req)?;
            cat_wire::encode_container(&mut enc, &created)?;
        }
        cat_wire::CMD_DELETE => {
            let kind = cat_wire::decode_kind(&mut d)?;
            let name = d.string()?;
            let revision = d.u64()?;
            d.finish()?;
            rbac::authorize_catalog_mutation(role, kind)?;
            directory.delete(kind, &name, revision)?;
        }
        cat_wire::CMD_RESOLVE => {
            let kind = cat_wire::decode_kind(&mut d)?;
            let name = d.string()?;
            d.finish()?;
            let dataset = match kind {
                contracts::containers::Kind::Bucket => directory.bucket(&name)?,
                contracts::containers::Kind::Share => directory
                    .containers(contracts::containers::Kind::Share)?
                    .into_iter()
                    .find(|c| c.name == name)
                    .map(|c| model::DatasetId(c.dataset))
                    .ok_or(Error::NotFound)?,
            };
            cat_wire::encode_dataset(&mut enc, dataset);
        }
        cat_wire::CMD_LEASE_ENTER => {
            let dataset = cat_wire::decode_dataset(&mut d)?;
            let requested_ttl_ms = d.u32()?;
            d.finish()?;
            let ttl_ms = if requested_ttl_ms == 0 {
                cat_wire::DEFAULT_LEASE_TTL_MS
            } else {
                requested_ttl_ms.min(cat_wire::MAX_LEASE_TTL_MS)
            };
            let guard = directory.enter(dataset)?;
            let lease_id = leases.insert(guard, Duration::from_millis(u64::from(ttl_ms)))?;
            enc.u64(lease_id);
            enc.u32(ttl_ms);
        }
        cat_wire::CMD_LEASE_RELEASE => {
            let lease_id = d.u64()?;
            d.finish()?;
            leases.release(lease_id);
        }
        cat_wire::CMD_UPLOAD_ACTIVITY => {
            let dataset = cat_wire::decode_dataset(&mut d)?;
            d.finish()?;
            let pending = match upload_activity {
                Some(activity) => activity.has_pending(dataset)?,
                None => false,
            };
            enc.u8(u8::from(pending));
        }
        _ => return Err(Error::InvalidArgument("unknown catalog RPC command")),
    }
    enc.finish()
}
