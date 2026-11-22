//! Explicit active S3 placement. Remote owners are authenticated independently of public S3.
pub(crate) mod gateway;
mod transfer;

use super::{Settings as Native, resolve};
use contracts::{
    ObjectService,
    routing::{OwnerMap, ShardId},
    state::{MAX_ATOMIC_STATE_BYTES, StateCondition, StateMutation, StateStore, StateValue},
};
use model::{ChunkId, DatasetId, Error, Result};
use node::{ObjectRange, RangeObjects};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{self, Read},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
pub(crate) use transfer::{
    activate, authorize, probe_remote, transfer, verify_rebased_copy, verify_remote,
};
use transport::{ClientConfig, ObjectClient, ServerConfig, ServerHandle};
use zeroize::Zeroizing;

const MAX_PEM_BYTES: usize = 128 * 1024;
const MAX_DATASET: u64 = 1 << 63; // Managed catalog IDs begin here.
const BINDING_SCOPE: &str = "object-owner-binding";
const BINDING_KEY: &str = "placement";
const FREEZE_KEY: &str = "freeze";
const PREPARED_COPY_KEY: &str = "prepared-copy";

type Service = Arc<dyn ObjectService>;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub epoch: u64,
    #[serde(default)]
    datasets: Vec<Dataset>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) pools: Vec<Placement>,
    pub(super) owner: Option<Owner>,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Placement {
    pub(super) shard: u32,
    pub(super) devices: Vec<PathBuf>,
    pub(super) memory_bytes: usize,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Dataset {
    dataset: u64,
    ranges: Vec<Range>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Range {
    start: String,
    shard: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner_epoch: Option<u64>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    reserved: bool,
    address: Option<SocketAddr>,
    token_file: Option<PathBuf>,
    tls: Option<Tls>,
}

impl Range {
    fn epoch(&self, map_epoch: u64) -> u64 {
        self.owner_epoch.unwrap_or(map_epoch)
    }

    fn connect(&self, limits: PeerLimits, map_epoch: u64) -> Result<ObjectClient> {
        let address = self
            .address
            .ok_or(Error::InvalidArgument("object owner is not remote"))?;
        let path = self
            .token_file
            .as_deref()
            .ok_or(Error::InvalidArgument("object peer token file is required"))?;
        let mut config = ClientConfig::new(address, token(path)?);
        config.timeout = limits.timeout;
        config.max_stream_bytes = config.max_stream_bytes.max(limits.max_object_bytes);
        let epoch = self.epoch(map_epoch);
        if let Some(tls) = &self.tls {
            let pem = tls.read()?;
            ObjectClient::with_tls(config, epoch, &pem.ca, &pem.certificate, &pem.key)
        } else {
            ObjectClient::with_config(config, epoch)
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct PeerLimits {
    timeout: Duration,
    max_object_bytes: u64,
}

impl From<&Native> for PeerLimits {
    fn from(native: &Native) -> Self {
        Self {
            timeout: rpc_timeout(native),
            max_object_bytes: native.s3.as_ref().map_or(0, |s3| s3.max_object_bytes),
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Owner {
    bind: SocketAddr,
    token_file: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    transfer_public_key_file: Option<PathBuf>,
    dataset: u64,
    start: String,
    end: Option<String>,
    max_stream_bytes: Option<u64>,
    tls: Option<Tls>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Tls {
    ca_file: PathBuf,
    certificate_file: PathBuf,
    key_file: PathBuf,
}

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
struct Binding<'a> {
    dataset: u64,
    start: &'a str,
    end: Option<&'a str>,
    shard: Option<u32>,
    epoch: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FreezeReceipt {
    version: u8,
    pool: [u8; 16],
    epoch: u64,
    cut_generation: u64,
    binding_hash: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    store_instance: Option<[u8; 16]>,
}

impl FreezeReceipt {
    fn source_store(self) -> [u8; 16] {
        self.store_instance.unwrap_or(self.pool)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreparedCopyReceipt {
    version: u8,
    source: FreezeReceipt,
    destination_generation: u64,
    copy_id: [u8; 16],
}

fn encode_bindings(mut scopes: Vec<Binding<'_>>) -> Result<Vec<u8>> {
    scopes.sort_unstable();
    scopes.dedup();
    let value =
        serde_json::to_vec(&(1u8, scopes)).map_err(|error| Error::Backend(Box::new(error)))?;
    if value.len() > MAX_ATOMIC_STATE_BYTES {
        return Err(Error::InvalidArgument(
            "object owner binding exceeds atomic state budget",
        ));
    }
    Ok(value)
}

fn freeze_receipt(
    pool: &pool::Pool,
    bytes: &[u8],
    binding: Option<&[u8]>,
) -> Result<FreezeReceipt> {
    let invalid = || Error::Corruption("invalid object owner freeze record".into());
    let binding = binding
        .ok_or_else(|| Error::Corruption("object owner freeze has no durable binding".into()))?;
    let receipt: FreezeReceipt = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if receipt.version != 1
        || receipt.pool != pool.id()
        || receipt.epoch == 0
        || receipt.cut_generation == 0
        || receipt.cut_generation >= pool.raw_store().generation()?
        || receipt.binding_hash != ChunkId::from_bytes(binding).0
    {
        return Err(invalid());
    }
    Ok(receipt)
}

fn frozen() -> Error {
    Error::Conflict("object owner is durably frozen".into())
}

pub(crate) fn ensure_unfrozen(pool: &pool::Pool) -> Result<()> {
    let records = pool.protocol_records(BINDING_SCOPE)?;
    if let Some(seal) = records.load(FREEZE_KEY)? {
        let binding = records.load(BINDING_KEY)?;
        freeze_receipt(pool, &seal, binding.as_deref())?;
        return Err(frozen());
    }
    Ok(())
}

pub(crate) fn reject_offline_object_mutation(pool: &pool::Pool) -> Result<()> {
    let records = pool.protocol_records(BINDING_SCOPE)?;
    if records.load(FREEZE_KEY)?.is_some() || records.load(BINDING_KEY)?.is_some() {
        return Err(Error::Conflict(
            "offline object mutation is disabled for a bound or frozen object owner".into(),
        ));
    }
    Ok(())
}

fn dedicated_owner(placement: &Settings) -> Result<&Owner> {
    placement
        .owner
        .as_ref()
        .filter(|_| placement.datasets.is_empty() && placement.pools.is_empty())
        .ok_or(Error::InvalidArgument(
            "object owner freeze requires one dedicated owner scope",
        ))
}

fn load_freeze_state(
    pool: &pool::Pool,
    records: &dyn StateStore,
) -> Result<(Option<StateValue>, Option<FreezeReceipt>)> {
    let binding = records.load(BINDING_KEY)?;
    let seal = records.load(FREEZE_KEY)?;
    let receipt = seal
        .as_ref()
        .map(|seal| freeze_receipt(pool, seal, binding.as_deref()))
        .transpose()?;
    Ok((binding, receipt))
}

fn source_state(
    placement: &Settings,
    pool: &pool::Pool,
    expected_epoch: u64,
    records: &dyn StateStore,
) -> Result<(Vec<u8>, Option<FreezeReceipt>)> {
    if expected_epoch == 0 || expected_epoch != placement.epoch {
        return Err(Error::Conflict(
            "object owner freeze epoch differs from the configured epoch".into(),
        ));
    }
    let desired = dedicated_binding(placement, expected_epoch)?;
    let (actual, existing) = load_freeze_state(pool, records)?;
    let actual = actual.ok_or_else(|| {
        Error::Conflict("object owner must be durably bound before freeze".into())
    })?;
    if actual.as_ref() != desired {
        return Err(Error::Conflict(
            "object owner binding differs from the durable placement".into(),
        ));
    }
    if let Some(receipt) = existing
        && (receipt.epoch != expected_epoch
            || receipt.source_store() != pool.object_store_instance()?)
    {
        return Err(Error::Corruption(
            "object owner freeze differs from the durable epoch or Store".into(),
        ));
    }
    Ok((desired, existing))
}

fn dedicated_binding(placement: &Settings, epoch: u64) -> Result<Vec<u8>> {
    let owner = dedicated_owner(placement)?;
    encode_bindings(vec![Binding {
        dataset: owner.dataset,
        start: &owner.start,
        end: owner.end.as_deref(),
        shard: None,
        epoch,
    }])
}

pub(crate) fn source_freeze_receipt(
    placement: &Settings,
    pool: &pool::Pool,
    expected_epoch: u64,
) -> Result<FreezeReceipt> {
    let records = pool.protocol_records(BINDING_SCOPE)?;
    transfer::require_copy_source(records.as_ref())?;
    source_state(placement, pool, expected_epoch, records.as_ref())?
        .1
        .ok_or_else(|| Error::Conflict("source object owner is not durably frozen".into()))
}

/// The caller opens this dedicated source Pool exclusively while its owner is stopped.
pub(crate) fn freeze_source(
    placement: &Settings,
    pool: &pool::Pool,
    expected_epoch: u64,
) -> Result<FreezeReceipt> {
    let records = pool.protocol_records(BINDING_SCOPE)?;
    let (desired, existing) = source_state(placement, pool, expected_epoch, records.as_ref())?;
    if let Some(receipt) = existing {
        return Ok(receipt);
    }

    let hash = ChunkId::from_bytes(&desired);
    let store_instance = pool.object_store_instance()?;
    let receipt = FreezeReceipt {
        version: 1,
        pool: pool.id(),
        epoch: expected_epoch,
        cut_generation: pool.checkpoint()?,
        binding_hash: hash.0,
        store_instance: (store_instance != pool.id()).then_some(store_instance),
    };
    let seal = serde_json::to_vec(&receipt).map_err(|error| Error::Backend(Box::new(error)))?;
    let changes = [
        StateMutation {
            key: BINDING_KEY.into(),
            condition: StateCondition::Revision(hash),
            value: Some(desired),
        },
        StateMutation {
            key: FREEZE_KEY.into(),
            condition: StateCondition::Missing,
            value: Some(seal),
        },
    ];
    transfer::freeze(records.as_ref(), changes)?;
    Ok(receipt)
}

pub(crate) fn verify_owner_copy_payloads(
    placement: &Settings,
    destination: &pool::Pool,
) -> Result<()> {
    let owner = dedicated_owner(placement)?;
    let objects = destination.user_objects();
    let dataset = DatasetId(owner.dataset);
    let mut after: Option<String> = None;
    loop {
        let page = objects.list_objects(dataset, "", after.as_deref(), 1)?;
        if page.objects.len() > 1
            || page.next_cursor.as_ref().is_some_and(|cursor| {
                page.objects
                    .last()
                    .is_none_or(|object| object.key != *cursor)
            })
        {
            return Err(Error::Corruption(
                "invalid prepared object copy page".into(),
            ));
        }
        if let Some(object) = page.objects.into_iter().next() {
            if object.dataset_id != dataset
                || object.key.is_empty()
                || object.key.as_str() < owner.start.as_str()
                || owner.end.as_ref().is_some_and(|end| object.key >= *end)
                || after
                    .as_ref()
                    .is_some_and(|previous| object.key <= *previous)
            {
                return Err(Error::Corruption(
                    "prepared object copy falls outside the source owner scope".into(),
                ));
            }
            objects.get_range(&object, 0, object.size, &mut io::sink())?;
        }
        let Some(next) = page.next_cursor else {
            return Ok(());
        };
        after = Some(next);
    }
}

/// Mark only the verified destination copy. The caller verifies distinct backing files.
pub(crate) fn mark_prepared_copy(
    source_receipt: &FreezeReceipt,
    destination: &pool::Pool,
) -> Result<PreparedCopyReceipt> {
    let records = destination.protocol_records(BINDING_SCOPE)?;
    let (_, seal) = load_freeze_state(destination, records.as_ref())?;
    if seal.as_ref() != Some(source_receipt) {
        return Err(Error::Conflict(
            "destination object copy differs from the source freeze".into(),
        ));
    }

    if let Some(value) = records.load(PREPARED_COPY_KEY)? {
        return transfer::decode_prepared(&value, *source_receipt, destination);
    }

    let copy_id = destination.object_store_instance()?;
    if copy_id == destination.id() || copy_id == source_receipt.source_store() {
        return Err(Error::Conflict(
            "prepared object copy requires an independent Store instance".into(),
        ));
    }
    let receipt = PreparedCopyReceipt {
        version: 2,
        source: *source_receipt,
        destination_generation: destination.raw_store().generation()?,
        copy_id,
    };
    let value = serde_json::to_vec(&receipt).map_err(|error| Error::Backend(Box::new(error)))?;
    records.apply(&[StateMutation {
        key: PREPARED_COPY_KEY.into(),
        condition: StateCondition::Missing,
        value: Some(value),
    }])?;
    Ok(receipt)
}

pub(crate) fn validate_bindings(
    placement: Option<&Settings>,
    primary: &pool::Pool,
    embedded: &BTreeMap<ShardId, Arc<pool::Pool>>,
) -> Result<()> {
    let mut primary_scopes = Vec::new();
    let mut embedded_scopes: BTreeMap<_, Vec<_>> =
        embedded.keys().map(|&shard| (shard, Vec::new())).collect();
    if let Some(placement) = placement {
        placement.check_embedded(embedded)?;
        for route in &placement.datasets {
            for (index, range) in route.ranges.iter().enumerate() {
                if range.address.is_some() || range.reserved {
                    continue;
                }
                let binding = Binding {
                    dataset: route.dataset,
                    start: &range.start,
                    end: route
                        .ranges
                        .get(index + 1)
                        .map(|range| range.start.as_str()),
                    shard: Some(range.shard),
                    epoch: range.epoch(placement.epoch),
                };
                embedded_scopes
                    .get_mut(&ShardId(range.shard))
                    .unwrap_or(&mut primary_scopes)
                    .push(binding);
            }
        }
        if let Some(owner) = &placement.owner {
            if let Some(scope) = primary_scopes
                .iter()
                .find(|scope| scope.dataset == owner.dataset)
            {
                if scope.start != owner.start || scope.end != owner.end.as_deref() {
                    return Err(Error::InvalidArgument(
                        "local object route differs from owner scope",
                    ));
                }
            } else {
                primary_scopes.push(Binding {
                    dataset: owner.dataset,
                    start: &owner.start,
                    end: owner.end.as_deref(),
                    shard: None,
                    epoch: placement.epoch,
                });
            }
        }
    }

    let mut missing = Vec::new();
    let mut check = |pool: &pool::Pool, scopes: Vec<Binding<'_>>| -> Result<()> {
        let desired = if scopes.is_empty() {
            None
        } else {
            Some(encode_bindings(scopes)?)
        };
        let records = pool.protocol_records(BINDING_SCOPE)?;
        let current = records.load(BINDING_KEY)?;
        if let Some(seal) = records.load(FREEZE_KEY)? {
            freeze_receipt(pool, &seal, current.as_deref())?;
            return Err(frozen());
        }
        match (current, desired) {
            (Some(current), desired) if Some(current.as_ref()) != desired.as_deref() => Err(
                Error::Conflict("object owner binding differs from the durable placement".into()),
            ),
            (None, Some(value)) => {
                missing.push((records, value));
                Ok(())
            }
            _ => Ok(()),
        }
    };
    check(primary, primary_scopes)?;
    for (shard, pool) in embedded {
        check(pool, embedded_scopes.remove(shard).unwrap())?;
    }
    for (records, value) in missing {
        records.apply(&[StateMutation {
            key: BINDING_KEY.into(),
            condition: StateCondition::Missing,
            value: Some(value),
        }])?;
    }
    Ok(())
}

impl Settings {
    fn check_embedded<T>(&self, embedded: &BTreeMap<ShardId, T>) -> Result<()> {
        if embedded.len() != self.pools.len()
            || self
                .pools
                .iter()
                .any(|pool| !embedded.contains_key(&ShardId(pool.shard)))
        {
            return Err(Error::InvalidArgument(
                "embedded object owners differ from configured Pools",
            ));
        }
        Ok(())
    }
    pub(super) fn bind(&self) -> Option<SocketAddr> {
        self.owner.as_ref().map(|owner| owner.bind)
    }

    pub(super) fn validate(&self, native: &Native) -> Result<()> {
        if self.epoch == 0 || (self.datasets.is_empty() && self.owner.is_none()) {
            return Err(Error::InvalidArgument(
                "object routing needs an epoch and active routes or owner",
            ));
        }
        let mut embedded = BTreeSet::new();
        let mut devices = BTreeSet::new();
        for placement in &self.pools {
            if !embedded.insert(placement.shard)
                || placement.memory_bytes == 0
                || !(1..=32).contains(&placement.devices.len())
                || placement
                    .devices
                    .iter()
                    .any(|path| !valid_path(path) || !devices.insert(path))
            {
                return Err(Error::InvalidArgument(
                    "invalid embedded object Pool placement",
                ));
            }
        }
        let mut used = BTreeSet::new();
        let mut datasets = BTreeSet::new();
        for route in &self.datasets {
            validate_dataset(native, route.dataset)?;
            if !has_bucket(native, route.dataset) || !datasets.insert(route.dataset) {
                return Err(Error::InvalidArgument(
                    "object route must select a distinct configured S3 dataset",
                ));
            }
            let ranges = route.layout();
            let reserved = route.reservations();
            let map = OwnerMap::new(
                self.epoch,
                ranges
                    .iter()
                    .filter(|range| !reserved.contains(&range.shard))
                    .map(|range| (range.shard, ())),
            )?;
            RangeObjects::validate_layout_with_reservations(&ranges, &map, &reserved)?;
            let mut local = None;
            for (index, range) in route.ranges.iter().enumerate() {
                if !(1..=self.epoch).contains(&range.epoch(self.epoch)) {
                    return Err(Error::InvalidArgument(
                        "object owner epoch exceeds active map bounds",
                    ));
                }
                if range.reserved {
                    if native.control_plane.is_none()
                        || self.owner.is_some()
                        || range.address.is_some()
                        || range.token_file.is_some()
                        || range.tls.is_some()
                        || embedded.contains(&range.shard)
                    {
                        return Err(Error::InvalidArgument(
                            "reserved range cannot have an active owner",
                        ));
                    }
                    continue;
                }
                match range.address {
                    Some(address) => {
                        if embedded.contains(&range.shard) {
                            return Err(Error::InvalidArgument(
                                "remote object range cannot bind an embedded Pool",
                            ));
                        }
                        if address.port() == 0
                            || address.ip().is_unspecified()
                            || address.ip().is_multicast()
                            || (!address.ip().is_loopback() && range.tls.is_none())
                            || range
                                .token_file
                                .as_ref()
                                .is_none_or(|path| !valid_path(path))
                            || range.tls.as_ref().is_some_and(|tls| !tls.valid_paths())
                        {
                            return Err(Error::InvalidArgument(
                                "invalid remote object owner address or authentication",
                            ));
                        }
                    }
                    None => {
                        if range.token_file.is_some() || range.tls.is_some() {
                            return Err(Error::InvalidArgument(
                                "local object range cannot use peer credentials",
                            ));
                        }
                        if embedded.contains(&range.shard) {
                            used.insert(range.shard);
                        } else if local.replace(index).is_some() {
                            return Err(Error::InvalidArgument(
                                "object dataset permits one primary local range",
                            ));
                        }
                    }
                }
            }
            if let Some(owner) = &self.owner
                && owner.dataset == route.dataset
            {
                let local = local.ok_or(Error::InvalidArgument(
                    "configured object owner must have a primary local route",
                ))?;
                let end = route
                    .ranges
                    .get(local + 1)
                    .map(|range| range.start.as_str());
                if route.ranges[local].start != owner.start
                    || end != owner.end.as_deref()
                    || route.ranges[local].epoch(self.epoch) != self.epoch
                {
                    return Err(Error::InvalidArgument(
                        "local object route differs from owner scope or epoch",
                    ));
                }
            }
        }
        if used != embedded {
            return Err(Error::InvalidArgument(
                "embedded object Pool must serve a local range",
            ));
        }
        if let Some(owner) = &self.owner {
            validate_dataset(native, owner.dataset)?;
            RangeObjects::validate_scope(&owner.start, owner.end.as_deref())?;
            if owner.bind.ip().is_multicast()
                || (!owner.bind.ip().is_loopback() && owner.tls.is_none())
                || !valid_path(&owner.token_file)
                || owner
                    .transfer_public_key_file
                    .as_ref()
                    .is_some_and(|path| !valid_path(path))
                || owner.tls.as_ref().is_some_and(|tls| !tls.valid_paths())
                || owner.max_stream_bytes == Some(0)
            {
                return Err(Error::InvalidArgument(
                    "invalid object owner listener or authentication",
                ));
            }
            if has_bucket(native, owner.dataset)
                && !datasets.contains(&owner.dataset)
                && (!owner.start.is_empty() || owner.end.is_some())
            {
                return Err(Error::InvalidArgument(
                    "public S3 dataset needs routing when its local owner serves only one range",
                ));
            }
        }
        Ok(())
    }

    pub(super) fn resolve_paths(&mut self, base: &Path) {
        for path in self.pools.iter_mut().flat_map(|pool| &mut pool.devices) {
            resolve_file(base, path);
        }
        for range in self
            .datasets
            .iter_mut()
            .flat_map(|dataset| &mut dataset.ranges)
        {
            if let Some(path) = &mut range.token_file {
                resolve_file(base, path);
            }
            if let Some(tls) = &mut range.tls {
                tls.resolve_paths(base);
            }
        }
        if let Some(owner) = &mut self.owner {
            resolve_file(base, &mut owner.token_file);
            if let Some(path) = &mut owner.transfer_public_key_file {
                resolve_file(base, path);
            }
            if let Some(tls) = &mut owner.tls {
                tls.resolve_paths(base);
            }
        }
    }

    pub(crate) fn validate_embedded_filesystems(&self, pool: &pool::Pool) -> Result<()> {
        for route in &self.datasets {
            check_no_filesystem(pool, DatasetId(route.dataset))?;
        }
        Ok(())
    }

    pub(crate) fn build_routes_with_embedded(
        &self,
        native: &Native,
        pool: &pool::Pool,
        local: &Service,
        embedded: &BTreeMap<ShardId, Service>,
    ) -> Result<BTreeMap<DatasetId, Arc<RangeObjects>>> {
        self.check_embedded(embedded)?;
        let mut routes = BTreeMap::new();
        for dataset in self
            .datasets
            .iter()
            .map(|entry| entry.dataset)
            .chain(self.owner.iter().map(|owner| owner.dataset))
        {
            check_no_filesystem(pool, DatasetId(dataset))?;
        }
        if let Some(s3) = &native.s3 {
            let mut datasets: BTreeMap<_, _> = s3.buckets.values().map(|&id| (id, None)).collect();
            for route in &self.datasets {
                datasets.insert(route.dataset, Some(route));
            }
            for (&shard, service) in embedded {
                for (&dataset, route) in &datasets {
                    let scope = route
                        .and_then(|route| route.local_scope(|range| ShardId(range.shard) == shard));
                    check_local_namespace(service.as_ref(), DatasetId(dataset), scope)?;
                }
            }
        }
        for route in &self.datasets {
            let scope = route.local_scope(|range| !embedded.contains_key(&ShardId(range.shard)));
            check_local_namespace(local.as_ref(), DatasetId(route.dataset), scope)?;
            let owners = route
                .ranges
                .iter()
                .filter(|range| !range.reserved)
                .map(|range| {
                    let shard = ShardId(range.shard);
                    let service = if range.address.is_some() {
                        Arc::new(range.connect(native.into(), self.epoch)?) as Service
                    } else {
                        embedded.get(&shard).unwrap_or(local).clone()
                    };
                    Ok((shard, service))
                })
                .collect::<Result<Vec<_>>>()?;
            let objects = RangeObjects::with_reservations(
                DatasetId(route.dataset),
                route.layout(),
                Arc::new(OwnerMap::new(self.epoch, owners)?),
                &route.reservations(),
            )?;
            routes.insert(DatasetId(route.dataset), Arc::new(objects));
        }
        if let Some(owner) = &self.owner
            && !routes.contains_key(&DatasetId(owner.dataset))
        {
            check_local_namespace(
                local.as_ref(),
                DatasetId(owner.dataset),
                Some((&owner.start, owner.end.as_deref())),
            )?;
        }
        Ok(routes)
    }

    pub(crate) fn start_owner(
        &self,
        native: &Native,
        local: Service,
        pool: &pool::Pool,
    ) -> Result<Option<ServerHandle>> {
        let Some(owner) = &self.owner else {
            return Ok(None);
        };
        let service = Arc::new(RangeObjects::scoped_owner(
            self.epoch,
            DatasetId(owner.dataset),
            owner.start.clone(),
            owner.end.clone(),
            local,
        )?);
        let mut config = ServerConfig::loopback(owner.bind.port(), token(&owner.token_file)?);
        config.object_activation_digest = transfer::activation_digest(self, pool)?;
        if config.object_activation_digest.is_none()
            && self.datasets.is_empty()
            && native.s3.is_none()
            && native.nfs.is_none()
            && native.registry.is_none()
            && native.block.is_none()
        {
            config.object_activation_digest =
                Some(if owner.start.is_empty() && owner.end.is_none() {
                    gateway::enrollment::proof(pool.id(), owner.dataset, self.epoch)
                } else {
                    transport::control::owner_proof(
                        pool.id(),
                        owner.dataset,
                        self.epoch,
                        &owner.start,
                        owner.end.as_deref(),
                    )?
                });
        }
        config.bind = owner.bind;
        config.max_workers = config.max_workers.min(native.max_blocking_workers);
        config.request_timeout = rpc_timeout(native);
        let store = pool.raw_store();
        config.memory_reserve = Some(Arc::new(move |bytes| {
            Ok(Box::new(store.reserve_memory(bytes)?))
        }));
        if let Some(maximum) = owner.max_stream_bytes {
            config.max_stream_bytes = maximum;
        }
        let server = if let Some(tls) = &owner.tls {
            let pem = tls.read()?;
            transport::start_objects_tls(
                config,
                service,
                self.epoch,
                &pem.certificate,
                &pem.key,
                &pem.ca,
            )?
        } else {
            transport::start_objects(config, service, self.epoch)?
        };
        Ok(Some(server))
    }
}

impl Dataset {
    fn reservations(&self) -> BTreeSet<ShardId> {
        self.ranges
            .iter()
            .filter(|range| range.reserved)
            .map(|range| ShardId(range.shard))
            .collect()
    }

    fn local_scope(&self, select: impl Fn(&Range) -> bool) -> Option<(&str, Option<&str>)> {
        let index = self
            .ranges
            .iter()
            .position(|range| !range.reserved && range.address.is_none() && select(range))?;
        Some((
            self.ranges[index].start.as_str(),
            self.ranges.get(index + 1).map(|range| range.start.as_str()),
        ))
    }

    fn layout(&self) -> Vec<ObjectRange> {
        self.ranges
            .iter()
            .map(|range| ObjectRange {
                start: range.start.clone(),
                shard: ShardId(range.shard),
            })
            .collect()
    }
}

struct Pem {
    ca: Zeroizing<Vec<u8>>,
    certificate: Zeroizing<Vec<u8>>,
    key: Zeroizing<Vec<u8>>,
}

impl Tls {
    fn valid_paths(&self) -> bool {
        [&self.ca_file, &self.certificate_file, &self.key_file]
            .into_iter()
            .all(|path| valid_path(path))
    }

    fn resolve_paths(&mut self, base: &Path) {
        for path in [
            &mut self.ca_file,
            &mut self.certificate_file,
            &mut self.key_file,
        ] {
            resolve_file(base, path);
        }
    }

    fn read(&self) -> Result<Pem> {
        Ok(Pem {
            ca: read_file(&self.ca_file, MAX_PEM_BYTES)?,
            certificate: read_file(&self.certificate_file, MAX_PEM_BYTES)?,
            key: read_file(&self.key_file, MAX_PEM_BYTES)?,
        })
    }
}

fn valid_path(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.as_os_str().len() <= 4096
}

fn check_no_filesystem(pool: &pool::Pool, dataset: DatasetId) -> Result<()> {
    match pool.filesystem(dataset, false) {
        Ok(_) => Err(Error::InvalidArgument(
            "object routing conflicts with an existing filesystem dataset",
        )),
        Err(Error::NotFound) => Ok(()),
        Err(error) => Err(error),
    }
}

fn check_local_namespace(
    local: &dyn ObjectService,
    dataset: DatasetId,
    scope: Option<(&str, Option<&str>)>,
) -> Result<()> {
    let misplaced =
        || Error::Conflict("existing local objects fall outside the configured owner range".into());
    let Some((start, end)) = scope else {
        if !local.list_objects(dataset, "", None, 1)?.objects.is_empty() {
            return Err(misplaced());
        }
        return Ok(());
    };
    if !start.is_empty()
        && local
            .list_objects(dataset, "", None, 1)?
            .objects
            .first()
            .is_some_and(|first| first.key.as_str() < start)
    {
        return Err(misplaced());
    }
    if let Some(end) = end {
        match local.head_object(dataset, end) {
            Ok(_) => return Err(misplaced()),
            Err(Error::NotFound) => {}
            Err(error) => return Err(error),
        }
        if !local
            .list_objects(dataset, "", Some(end), 1)?
            .objects
            .is_empty()
        {
            return Err(misplaced());
        }
    }
    Ok(())
}

fn resolve_file(base: &Path, path: &mut PathBuf) {
    if !path.as_os_str().is_empty() {
        *path = resolve(base, path);
    }
}

fn validate_dataset(native: &Native, dataset: u64) -> Result<()> {
    if dataset >= MAX_DATASET
        || native
            .nfs
            .as_ref()
            .is_some_and(|nfs| nfs.dataset == dataset)
    {
        return Err(Error::InvalidArgument(
            "object routing conflicts with the native filesystem or managed dataset namespace",
        ));
    }
    Ok(())
}

fn has_bucket(native: &Native, dataset: u64) -> bool {
    native
        .s3
        .as_ref()
        .is_some_and(|s3| s3.buckets.values().any(|id| *id == dataset))
}

fn rpc_timeout(native: &Native) -> Duration {
    Duration::from_secs(native.s3.as_ref().map_or(
        native.drain_timeout_seconds.saturating_sub(2).min(30),
        |s3| s3.request_timeout_seconds,
    ))
}

fn token(path: &Path) -> Result<String> {
    let bytes = read_file(path, 258)?;
    let slice = bytes
        .strip_suffix(b"\r\n")
        .or_else(|| bytes.strip_suffix(b"\n"))
        .unwrap_or(&bytes);
    if !(32..=256).contains(&slice.len()) || !slice.iter().all(u8::is_ascii_graphic) {
        return Err(Error::InvalidArgument("invalid object RPC token file"));
    }
    Ok(std::str::from_utf8(slice)
        .expect("checked ASCII token")
        .to_owned())
}

fn read_file(path: &Path, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
    if !fs::metadata(path).is_ok_and(|metadata| metadata.is_file()) {
        return Err(Error::InvalidArgument(
            "object RPC credentials must be regular files",
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    File::open(path)
        .and_then(|file| file.take((maximum + 1) as u64).read_to_end(&mut bytes))
        .map_err(|_| Error::InvalidArgument("cannot read object RPC credential file"))?;
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(Error::InvalidArgument(
            "object RPC credential file exceeds size bounds",
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::ObjectCondition;
    use serde_json::{Value, json};

    fn settings(path: &Path, s3: Value, routes: Value, nfs: Value) -> Result<Native> {
        let storage = if routes.get("pools").is_some() {
            json!({"coordinated_io": true, "journaled_puts": true})
        } else {
            json!({})
        };
        let values = [
            ("DEVICES", json!([path.join("gateway.img")])),
            ("CONTROL_SOCKET", json!(path.join("control.sock"))),
            (
                "AUTH",
                json!({
                    "bind": "127.0.0.1:0",
                    "public_origin": "http://127.0.0.1:9400",
                    "allow_insecure_loopback": true,
                }),
            ),
            ("S3", s3),
            ("STORAGE", storage),
            ("OBJECT_ROUTING", routes),
            ("NFS", nfs),
        ];
        Native::check_env_with(values.into_iter().map(|(key, value)| {
            (
                format!("GAMJA_CONFIG__{key}").into(),
                value.to_string().into(),
            )
        }))
    }

    fn native(path: &Path, routes: Value, nfs: Value) -> Result<Native> {
        settings(
            path,
            json!({
                "bind": "127.0.0.1:0",
                "buckets": {"shared": 7},
                "work_directory": path.join("spool"),
            }),
            routes,
            nfs,
        )
    }

    fn layout(address: SocketAddr, token_file: &Path) -> Value {
        json!({
            "epoch": 1,
            "datasets": [{
                "dataset": 7,
                "ranges": [
                    {"start": "", "shard": 0},
                    {"start": "m", "shard": 1, "address": address, "token_file": token_file},
                ],
            }],
        })
    }

    fn embedded_layout(path: &Path) -> Value {
        json!({
            "epoch": 1,
            "pools": [
                {"shard": 1, "devices": [path.join("embedded-1.img")], "memory_bytes": 8388608},
                {"shard": 2, "devices": [path.join("embedded-2.img")], "memory_bytes": 8388608},
            ],
            "datasets": [{
                "dataset": 7,
                "ranges": [
                    {"start": "", "shard": 0},
                    {"start": "m", "shard": 1},
                    {"start": "t", "shard": 2},
                ],
            }],
        })
    }

    #[test]
    fn embedded_routes_use_each_local_pool_and_reject_misplaced_objects() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let native = native(temp.path(), embedded_layout(temp.path()), Value::Null)?;
        let routing = native.object_routing.as_ref().unwrap();
        let mut primary =
            pool::Pool::create_image(&native.devices()[0], 128 << 20, volume::Limits::default())?;
        primary.enable_object_journal()?;
        let local = primary.user_objects();
        let mut embedded = BTreeMap::new();
        for placement in &routing.pools {
            let mut pool = pool::Pool::create_image(
                &placement.devices[0],
                128 << 20,
                volume::Limits::default(),
            )?;
            routing.validate_embedded_filesystems(&pool)?;
            pool.enable_object_journal()?;
            embedded.insert(ShardId(placement.shard), pool.user_objects());
        }
        assert!(matches!(
            routing.build_routes_with_embedded(&native, &primary, &local, &BTreeMap::new()),
            Err(Error::InvalidArgument(_))
        ));
        let routes = routing.build_routes_with_embedded(&native, &primary, &local, &embedded)?;
        let dataset = DatasetId(7);
        let route = &routes[&dataset];
        for (owner, key) in [
            (&local, "apple"),
            (&embedded[&ShardId(1)], "mango"),
            (&embedded[&ShardId(2)], "zebra"),
        ] {
            let expected = route.put_object_bytes(
                dataset,
                key,
                key.as_bytes(),
                ObjectCondition::Missing,
                &[],
            )?;
            assert_eq!(owner.head_object(dataset, key)?, expected);
        }
        assert!(matches!(
            local.head_object(dataset, "mango"),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            embedded[&ShardId(2)].head_object(dataset, "mango"),
            Err(Error::NotFound)
        ));
        let listed = route.list_objects(dataset, "", None, 3)?;
        assert_eq!(
            listed
                .objects
                .iter()
                .map(|object| object.key.as_str())
                .collect::<Vec<_>>(),
            ["apple", "mango", "zebra"]
        );
        embedded[&ShardId(1)].put_object_bytes(
            dataset,
            "t",
            b"outside",
            ObjectCondition::Missing,
            &[],
        )?;
        assert!(matches!(
            routing.build_routes_with_embedded(&native, &primary, &local, &embedded),
            Err(Error::Conflict(_))
        ));
        Ok(())
    }

    #[test]
    fn embedded_placements_validate_routes_and_resolve_paths() {
        let temp = tempfile::tempdir().unwrap();
        let layout = embedded_layout(Path::new("stores"));
        let mut placement: Settings = serde_json::from_value(layout.clone()).unwrap();
        placement.resolve_paths(temp.path());
        assert_eq!(
            placement.pools[0].devices[0],
            temp.path().join("stores/embedded-1.img")
        );

        for bad in [
            ("/pools/1/shard", json!(1)),
            ("/pools/1/shard", json!(99)),
            ("/pools/1/devices", json!(["stores/embedded-1.img"])),
            ("/datasets/0/ranges/1/shard", json!(3)),
        ] {
            let mut candidate = layout.clone();
            *candidate.pointer_mut(bad.0).unwrap() = bad.1;
            assert!(
                native(temp.path(), candidate, Value::Null).is_err(),
                "{}",
                bad.0
            );
        }
        let mut remote = layout.clone();
        remote["datasets"][0]["ranges"][1]["address"] = json!("127.0.0.1:9400");
        remote["datasets"][0]["ranges"][1]["token_file"] = json!("peer.token");
        assert!(native(temp.path(), remote, Value::Null).is_err());
        let mut candidate = layout;
        candidate["owner"] = json!({
            "bind": "127.0.0.1:0", "dataset": 7, "start": "m", "end": "t",
            "token_file": "peer.token",
        });
        assert!(native(temp.path(), candidate, Value::Null).is_err());
    }

    #[test]
    fn owner_bindings_are_durable_and_prevalidated_before_stamping_new_stores() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let limits = volume::Limits::default();
        let mut local_layout = embedded_layout(temp.path());
        local_layout["owner"] = json!({
            "bind": "127.0.0.1:0", "dataset": 7, "start": "", "end": "m",
            "token_file": "peer.token",
        });
        let config = native(temp.path(), local_layout.clone(), Value::Null)?;
        let routing = config.object_routing.as_ref().unwrap();
        let primary = pool::Pool::create_image(&config.devices()[0], 128 << 20, limits.clone())?;
        let embedded = routing
            .pools
            .iter()
            .map(|placement| {
                let store =
                    pool::Pool::create_image(&placement.devices[0], 128 << 20, limits.clone())?;
                Ok((ShardId(placement.shard), Arc::new(store)))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        validate_bindings(Some(routing), &primary, &embedded)?;
        let record = |store: &pool::Pool| store.protocol_records(BINDING_SCOPE)?.load(BINDING_KEY);
        let manifest = record(&primary)?.unwrap();
        let value: Value = serde_json::from_slice(&manifest).unwrap();
        // The listener and its advertised range name one scope with the known shard.
        assert_eq!(
            value,
            json!([1, [{"dataset":7,"start":"","end":"m","shard":0,"epoch":1}]])
        );

        assert!(matches!(
            validate_bindings(None, &primary, &BTreeMap::new()),
            Err(Error::Conflict(_))
        ));
        local_layout["epoch"] = json!(2);
        let changed = native(temp.path(), local_layout, Value::Null)?;
        assert!(matches!(
            validate_bindings(changed.object_routing.as_ref(), &primary, &embedded),
            Err(Error::Conflict(_))
        ));
        let fresh =
            pool::Pool::create_image(temp.path().join("fresh.img"), 128 << 20, limits.clone())?;
        let moved = BTreeMap::from([
            (ShardId(1), embedded[&ShardId(2)].clone()),
            (ShardId(2), embedded[&ShardId(1)].clone()),
        ]);
        assert!(matches!(
            validate_bindings(Some(routing), &fresh, &moved),
            Err(Error::Conflict(_))
        ));
        assert!(record(&fresh)?.is_none());

        let token = temp.path().join("peer.token");
        let remote_address: SocketAddr = "127.0.0.1:9400".parse().unwrap();
        let mut remote_only = layout(remote_address, &token);
        remote_only["datasets"][0]["ranges"][0]["address"] = json!(remote_address);
        remote_only["datasets"][0]["ranges"][0]["token_file"] = json!(token);
        let remote_only = native(temp.path(), remote_only, Value::Null)?;
        assert!(matches!(
            validate_bindings(
                remote_only.object_routing.as_ref(),
                &primary,
                &BTreeMap::new()
            ),
            Err(Error::Conflict(_))
        ));
        validate_bindings(
            remote_only.object_routing.as_ref(),
            &fresh,
            &BTreeMap::new(),
        )?;
        assert!(record(&fresh)?.is_none());

        let generation = primary.raw_store().generation()?;
        drop((primary, embedded, moved));
        let primary = pool::Pool::open(config.devices(), limits.clone())?;
        let embedded = routing
            .pools
            .iter()
            .map(|placement| {
                let store = pool::Pool::open(&placement.devices, limits.clone())?;
                Ok((ShardId(placement.shard), Arc::new(store)))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        validate_bindings(Some(routing), &primary, &embedded)?;
        assert_eq!(primary.raw_store().generation()?, generation);
        assert_eq!(record(&primary)?, Some(manifest));
        Ok(())
    }

    #[test]
    fn source_freeze_certifies_approved_data_and_retries_without_another_commit() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let limits = volume::Limits::default();
        let owner = settings(
            temp.path(),
            Value::Null,
            json!({"epoch": 7, "owner": {
                "bind": "127.0.0.1:0", "dataset": 7, "start": "m", "end": "t",
                "token_file": "peer.token",
            }}),
            Value::Null,
        )?;
        let routing = owner.object_routing.as_ref().unwrap();
        let mut pool = pool::Pool::create_image(&owner.devices()[0], 128 << 20, limits.clone())?;
        pool.enable_object_journal()?;
        reject_offline_object_mutation(&pool)?;
        assert!(matches!(
            freeze_source(routing, &pool, 7),
            Err(Error::Conflict(_))
        ));
        assert!(
            pool.protocol_records(BINDING_SCOPE)?
                .load(FREEZE_KEY)?
                .is_none()
        );
        validate_bindings(Some(routing), &pool, &BTreeMap::new())?;
        assert!(matches!(
            reject_offline_object_mutation(&pool),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            freeze_source(routing, &pool, 8),
            Err(Error::Conflict(_))
        ));

        let generation = pool.raw_store().generation()?;
        let object = pool.user_objects().put_object_bytes(
            DatasetId(7),
            "mango",
            b"durable before freeze",
            ObjectCondition::Missing,
            &[],
        )?;
        assert_eq!(pool.raw_store().generation()?, generation);
        let receipt = freeze_source(routing, &pool, 7)?;
        assert_eq!(receipt.pool, pool.id());
        assert!(receipt.cut_generation > generation);
        assert_eq!(
            pool.object_journal_checkpoint_readiness()?,
            pool::CheckpointReadiness::Empty
        );
        let sealed_generation = pool.raw_store().generation()?;
        assert!(sealed_generation > receipt.cut_generation);
        drop(pool);

        let pool = pool::Pool::open(owner.devices(), limits)?;
        assert_eq!(freeze_source(routing, &pool, 7)?, receipt);
        assert_eq!(pool.raw_store().generation()?, sealed_generation);
        let mut actual = Vec::new();
        pool.user_objects()
            .get_range(&object, 0, object.size, &mut actual)?;
        assert_eq!(actual, b"durable before freeze");
        assert!(
            matches!(ensure_unfrozen(&pool), Err(Error::Conflict(message)) if message == "object owner is durably frozen")
        );
        assert!(matches!(
            validate_bindings(None, &pool, &BTreeMap::new()),
            Err(Error::Conflict(_))
        ));
        Ok(())
    }

    #[test]
    fn source_freeze_recovers_active_or_frozen_at_the_seal_witness() -> Result<()> {
        use volume::device::{FaultAction, FaultInjection};

        let temp = tempfile::tempdir()?;
        let limits = volume::Limits::default();
        let owner = settings(
            temp.path(),
            Value::Null,
            json!({"epoch": 7, "owner": {
                "bind": "127.0.0.1:0", "dataset": 7, "start": "m", "end": "t",
                "token_file": "peer.token",
            }}),
            Value::Null,
        )?;
        let routing = owner.object_routing.as_ref().unwrap();
        let image = &owner.devices()[0];
        let mut pool = pool::Pool::create_image(image, 16 << 20, limits.clone())?;
        pool.enable_object_journal()?;
        validate_bindings(Some(routing), &pool, &BTreeMap::new())?;
        let body = b"already checkpointed before seal";
        let object = pool.user_objects().put_object_bytes(
            DatasetId(7),
            "mango",
            body,
            ObjectCondition::Missing,
            b"source metadata",
        )?;
        assert_eq!(pool.checkpoint_object_journal()?, 1);
        assert_eq!(
            pool.object_journal_checkpoint_readiness()?,
            pool::CheckpointReadiness::Empty
        );
        let base = pool.raw_store().generation()?;
        drop(pool);

        // Keep the Pool UUID and tree shape identical. All arms start with an empty replay suffix,
        // so restoring this temporary image leaves the existing journal sidecar untouched.
        let seed = temp.path().join("seed.img");
        fs::copy(image, &seed)?;
        let restore = || {
            fs::copy(&seed, image)?;
            pool::Pool::open(owner.devices(), limits.clone())
        };
        let inject = |store: &volume::Store, event, action| -> Result<()> {
            let mut tx = store.begin_write()?;
            tx.inject_fault(Some(FaultInjection { event, action }))?;
            tx.abort()
        };
        let events = |store: &volume::Store| {
            let io = store.telemetry().commit.io;
            (io.write_calls + io.flush_calls) as usize
        };
        let (checkpoint_events, last_witness, receipt) = {
            let checkpoint = restore()?;
            let checkpoint_store = checkpoint.raw_store();
            // Use the fault-aware I/O path in both calibration runs and the fault arms.
            inject(&checkpoint_store, usize::MAX, FaultAction::FailBefore)?;
            let before = events(&checkpoint_store);
            assert_eq!(checkpoint.checkpoint()?, base + 1);
            let checkpoint_events = events(&checkpoint_store) - before;
            drop((checkpoint_store, checkpoint));

            let calibrated = restore()?;
            let store = calibrated.raw_store();
            inject(&store, usize::MAX, FaultAction::FailBefore)?;
            let before = store.telemetry().commit;
            let before_events = events(&store);
            let receipt = freeze_source(routing, &calibrated, 7)?;
            let after = store.telemetry().commit;
            assert_eq!(receipt.cut_generation, base + 1);
            assert_eq!(store.generation()?, base + 2);
            assert_eq!(after.device_commit.count - before.device_commit.count, 2);
            assert_eq!(after.witness_b.count - before.witness_b.count, 2);
            let last_witness = events(&store) - before_events;
            assert!(last_witness > checkpoint_events + 1);
            (checkpoint_events, last_witness, receipt)
        };

        // The first checkpoint is already durable at checkpoint_events + 1. That event
        // starts the seal CAS I/O, while the final event completes its second witness sync.
        for (event, action, sealed) in [
            (checkpoint_events + 1, FaultAction::FailBefore, false),
            (last_witness, FaultAction::FailAfter, true),
        ] {
            let pool = restore()?;
            let store = pool.raw_store();
            inject(&store, event, action)?;
            let result = freeze_source(routing, &pool, 7);
            assert!(result.is_err(), "{action:?} at event {event}");
            if sealed {
                assert!(matches!(result, Err(Error::OutcomeUnknown(_))));
            }
            assert!(store.is_fenced());
            assert_eq!(store.generation()?, base + 1);
            drop((store, pool));

            let reopened = pool::Pool::open(owner.devices(), limits.clone())?;
            let generation = reopened.raw_store().generation()?;
            assert_eq!(generation, base + if sealed { 2 } else { 1 });
            assert_eq!(
                reopened.user_objects().head_object(DatasetId(7), "mango")?,
                object
            );
            let mut actual = Vec::new();
            reopened
                .user_objects()
                .get_range(&object, 0, object.size, &mut actual)?;
            assert_eq!(actual, body);
            if sealed {
                assert!(
                    matches!(ensure_unfrozen(&reopened), Err(Error::Conflict(message)) if message == "object owner is durably frozen")
                );
                assert_eq!(freeze_source(routing, &reopened, 7)?, receipt);
                assert_eq!(reopened.raw_store().generation()?, generation);
            } else {
                ensure_unfrozen(&reopened)?;
                validate_bindings(Some(routing), &reopened, &BTreeMap::new())?;
                assert!(
                    reopened
                        .protocol_records(BINDING_SCOPE)?
                        .load(FREEZE_KEY)?
                        .is_none()
                );
            }
        }
        Ok(())
    }

    #[test]
    fn source_freeze_rejects_a_missing_binding_or_malformed_seal() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let pool = pool::Pool::create_image(
            temp.path().join("pool.img"),
            128 << 20,
            volume::Limits::default(),
        )?;
        let records = pool.protocol_records(BINDING_SCOPE)?;
        records.save(FREEZE_KEY, b"malformed")?;
        assert!(
            matches!(ensure_unfrozen(&pool), Err(Error::Corruption(message)) if message == "object owner freeze has no durable binding")
        );
        assert!(matches!(
            reject_offline_object_mutation(&pool),
            Err(Error::Conflict(_))
        ));
        let binding = encode_bindings(vec![Binding {
            dataset: 7,
            start: "m",
            end: Some("t"),
            shard: None,
            epoch: 7,
        }])?;
        records.save(BINDING_KEY, &binding)?;
        assert!(
            matches!(ensure_unfrozen(&pool), Err(Error::Corruption(message)) if message == "invalid object owner freeze record")
        );
        assert!(matches!(
            validate_bindings(None, &pool, &BTreeMap::new()),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn prepared_copy_marker_checks_exact_source_and_keeps_both_owners_frozen() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let limits = volume::Limits::default();
        let owner = settings(
            temp.path(),
            Value::Null,
            json!({"epoch": 7, "owner": {
                "bind": "127.0.0.1:0", "dataset": 7, "start": "m", "end": "t",
                "token_file": "peer.token",
            }}),
            Value::Null,
        )?;
        let routing = owner.object_routing.as_ref().unwrap();
        let mut source = pool::Pool::create_image(&owner.devices()[0], 64 << 20, limits.clone())?;
        source.enable_object_journal()?;
        validate_bindings(Some(routing), &source, &BTreeMap::new())?;
        let before = source.raw_store().generation()?;
        assert!(matches!(
            source_freeze_receipt(routing, &source, 7),
            Err(Error::Conflict(_))
        ));
        assert_eq!(source.raw_store().generation()?, before);
        let dataset = DatasetId(7);
        for key in ["mango", "orange"] {
            source.user_objects().put_object_bytes(
                dataset,
                key,
                key.as_bytes(),
                ObjectCondition::Missing,
                &[],
            )?;
        }
        let seal = freeze_source(routing, &source, 7)?;
        let source_generation = source.raw_store().generation()?;
        assert_eq!(source_freeze_receipt(routing, &source, 7)?, seal);
        assert_eq!(source.raw_store().generation()?, source_generation);
        let image =
            source.prepare_object_owner_copy(&temp.path().join("destination"), |_| Ok(()))?;
        drop(source);
        let paths = std::slice::from_ref(&image);
        let destination = pool::Pool::open_for_object_owner_transfer(paths, limits.clone())?;
        let mut wrong = seal;
        wrong.epoch += 1;
        assert!(matches!(
            mark_prepared_copy(&wrong, &destination),
            Err(Error::Conflict(_))
        ));
        assert!(
            destination
                .protocol_records(BINDING_SCOPE)?
                .load(PREPARED_COPY_KEY)?
                .is_none()
        );
        let objects = destination.user_objects();
        objects.put_object_bytes(dataset, "t", b"outside", ObjectCondition::Missing, &[])?;
        assert!(matches!(
            verify_owner_copy_payloads(routing, &destination),
            Err(Error::Corruption(_))
        ));
        objects.delete_object(dataset, "t", ObjectCondition::Any)?;
        verify_owner_copy_payloads(routing, &destination)?;

        let receipt = mark_prepared_copy(&seal, &destination)?;
        let destination_generation = destination.raw_store().generation()?;
        assert_eq!(receipt.source, seal);
        assert!(matches!(
            ensure_unfrozen(&destination),
            Err(Error::Conflict(_))
        ));
        drop((destination, objects));
        let destination = pool::Pool::open_for_object_owner_transfer(paths, limits.clone())?;
        assert_eq!(mark_prepared_copy(&seal, &destination)?, receipt);
        assert_eq!(
            destination.raw_store().generation()?,
            destination_generation
        );

        let source = pool::Pool::open(owner.devices(), limits)?;
        assert!(matches!(ensure_unfrozen(&source), Err(Error::Conflict(_))));
        assert_eq!(source.raw_store().generation()?, source_generation);
        assert!(
            source
                .protocol_records(BINDING_SCOPE)?
                .load(PREPARED_COPY_KEY)?
                .is_none()
        );
        Ok(())
    }

    #[test]
    fn routes_explicit_dataset_over_tcp_without_local_fallback() {
        let temp = tempfile::tempdir().unwrap();
        let secret = "q".repeat(40);
        let token_file = temp.path().join("peer.token");
        fs::write(&token_file, format!("{secret}\n")).unwrap();
        let dataset = DatasetId(7);
        let remote = pool::Pool::create_image(
            temp.path().join("remote.img"),
            128 << 20,
            volume::Limits {
                cache_bytes: 0,
                ..Default::default()
            },
        )
        .unwrap();
        let peer = settings(
            temp.path(),
            Value::Null,
            json!({
                "epoch": 1,
                "owner": {
                    "bind": "127.0.0.1:0",
                    "token_file": token_file,
                    "dataset": 7,
                    "start": "m",
                },
            }),
            Value::Null,
        )
        .unwrap();
        let placement = peer.object_routing.as_ref().unwrap();
        let backing = remote.user_objects();
        validate_bindings(Some(placement), &remote, &BTreeMap::new()).unwrap();
        let manifest = remote
            .protocol_records(BINDING_SCOPE)
            .unwrap()
            .load(BINDING_KEY)
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&manifest).unwrap(),
            json!([1, [{"dataset":7,"start":"m","end":null,"shard":null,"epoch":1}]])
        );
        placement
            .build_routes_with_embedded(&peer, &remote, &backing, &BTreeMap::new())
            .unwrap();
        let server = placement
            .start_owner(&peer, backing, &remote)
            .unwrap()
            .unwrap();
        let native = native(
            temp.path(),
            layout(server.address(), &token_file),
            Value::Null,
        )
        .unwrap();
        let gateway =
            pool::Pool::create_image(&native.devices()[0], 128 << 20, volume::Limits::default())
                .unwrap();
        let local = gateway.user_objects();
        validate_bindings(native.object_routing.as_ref(), &gateway, &BTreeMap::new()).unwrap();
        let routed = native
            .object_routing
            .as_ref()
            .unwrap()
            .build_routes_with_embedded(&native, &gateway, &local, &BTreeMap::new())
            .unwrap();
        let objects = routed.get(&dataset).unwrap();
        objects
            .put_object_bytes(dataset, "apple", b"left", ObjectCondition::Missing, &[])
            .unwrap();
        let object = objects
            .put_object_bytes(dataset, "mango", b"right", ObjectCondition::Missing, &[])
            .unwrap();
        assert!(matches!(
            local.head_object(dataset, "mango"),
            Err(Error::NotFound)
        ));
        assert_eq!(
            remote.user_objects().head_object(dataset, "mango").unwrap(),
            object
        );
        let page = objects.list_objects(dataset, "", None, 2).unwrap();
        assert_eq!(
            page.objects
                .iter()
                .map(|object| object.key.as_str())
                .collect::<Vec<_>>(),
            ["apple", "mango"]
        );
        let mut bytes = Vec::new();
        objects
            .get_range(&object, 0, object.size, &mut bytes)
            .unwrap();
        assert_eq!(bytes, b"right");

        let store = remote.raw_store();
        let headroom = (2 << 20) + (512 << 10);
        let pressure = store
            .reserve_memory(
                store.limits().memory_bytes - store.budget_stats().used_bytes - headroom,
            )
            .unwrap();
        let direct = remote
            .user_objects()
            .open_read(dataset, "mango")
            .unwrap()
            .unwrap();
        assert_eq!(direct.object, object);
        drop(direct);
        let whole = || objects.open_whole_read(dataset, "mango").unwrap();
        assert!(matches!(whole(), Err(Error::ResourceExhausted(_))));
        drop(pressure);
        let opened = whole().unwrap();
        assert_eq!(opened.object, object);
        bytes.clear();
        opened.body.copy(0, object.size, &mut bytes).unwrap();
        assert_eq!(bytes, b"right");

        let mut updated_layout = layout(server.address(), &token_file);
        updated_layout["epoch"] = json!(2);
        for range in updated_layout["datasets"][0]["ranges"]
            .as_array_mut()
            .unwrap()
        {
            range["owner_epoch"] = json!(1);
        }
        let updated = self::native(temp.path(), updated_layout, Value::Null).unwrap();
        let updated_placement = updated.object_routing.as_ref().unwrap();
        validate_bindings(Some(updated_placement), &gateway, &BTreeMap::new()).unwrap();
        let updated_routes = updated_placement
            .build_routes_with_embedded(&updated, &gateway, &local, &BTreeMap::new())
            .unwrap();
        assert_eq!(
            updated_routes[&dataset]
                .head_object(dataset, "mango")
                .unwrap(),
            object
        );
        assert_eq!(
            updated_routes[&dataset]
                .head_object(dataset, "apple")
                .unwrap()
                .key,
            "apple"
        );

        let stale =
            ObjectClient::with_config(ClientConfig::new(server.address(), secret.clone()), 2)
                .unwrap();
        assert!(matches!(
            stale.put_object_bytes(
                dataset,
                "moved",
                b"wrong epoch",
                ObjectCondition::Missing,
                &[]
            ),
            Err(Error::Conflict(_))
        ));
        assert!(matches!(
            remote.user_objects().head_object(dataset, "moved"),
            Err(Error::NotFound)
        ));
        let bypass =
            ObjectClient::with_config(ClientConfig::new(server.address(), secret), 1).unwrap();
        assert!(matches!(
            bypass.put_object_bytes(dataset, "apple", b"wrong", ObjectCondition::Missing, &[]),
            Err(Error::NotFound)
        ));
        assert!(matches!(
            remote.user_objects().head_object(dataset, "apple"),
            Err(Error::NotFound)
        ));
        server.shutdown().unwrap();
        assert!(objects.head_object(dataset, "mango").is_err());
        let local_object = objects
            .put_object_bytes(
                dataset,
                "berry",
                b"local route",
                ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let local_read = objects.open_whole_read(dataset, "berry").unwrap().unwrap();
        assert_eq!(local_read.object, local_object);
        bytes.clear();
        local_read
            .body
            .copy(0, local_object.size, &mut bytes)
            .unwrap();
        assert_eq!(bytes, b"local route");
        assert!(matches!(
            local.head_object(dataset, "mango"),
            Err(Error::NotFound)
        ));
        local
            .put_object_bytes(dataset, "orange", b"unmoved", ObjectCondition::Missing, &[])
            .unwrap();
        assert!(matches!(
            native
                .object_routing
                .as_ref()
                .unwrap()
                .build_routes_with_embedded(&native, &gateway, &local, &BTreeMap::new()),
            Err(Error::Conflict(_))
        ));
    }

    #[test]
    fn rejects_plain_remote_peers_and_shared_nfs_datasets() {
        let temp = tempfile::tempdir().unwrap();
        let token_file = temp.path().join("peer.token");
        assert!(
            native(
                temp.path(),
                layout("192.0.2.1:9400".parse().unwrap(), &token_file),
                Value::Null
            )
            .is_err()
        );
        let local = layout("127.0.0.1:9400".parse().unwrap(), &token_file);
        assert!(
            native(
                temp.path(),
                local,
                json!({"bind": "127.0.0.1:0", "dataset": 7})
            )
            .is_err()
        );
    }
}
