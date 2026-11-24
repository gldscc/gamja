//! Durable object-owner placement bindings, source freeze seals, and prepared-copy verification.

use super::{Owner, Settings, transfer};
use contracts::{
    routing::ShardId,
    state::{MAX_ATOMIC_STATE_BYTES, StateCondition, StateMutation, StateStore, StateValue},
};
use model::{ChunkId, DatasetId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io};

pub(super) const BINDING_SCOPE: &str = "object-owner-binding";
pub(super) const BINDING_KEY: &str = "placement";
pub(super) const FREEZE_KEY: &str = "freeze";
pub(super) const PREPARED_COPY_KEY: &str = "prepared-copy";

#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Binding<'a> {
    pub(super) dataset: u64,
    pub(super) start: &'a str,
    pub(super) end: Option<&'a str>,
    pub(super) shard: Option<u32>,
    pub(super) epoch: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct FreezeReceipt {
    pub(super) version: u8,
    pub(super) pool: [u8; 16],
    pub(super) epoch: u64,
    pub(super) cut_generation: u64,
    pub(super) binding_hash: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) store_instance: Option<[u8; 16]>,
}

impl FreezeReceipt {
    pub(super) fn source_store(self) -> [u8; 16] {
        self.store_instance.unwrap_or(self.pool)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreparedCopyReceipt {
    pub(super) version: u8,
    pub(super) source: FreezeReceipt,
    pub(super) destination_generation: u64,
    pub(super) copy_id: [u8; 16],
}

pub(super) fn encode_bindings(mut scopes: Vec<Binding<'_>>) -> Result<Vec<u8>> {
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

pub(super) fn dedicated_owner(placement: &Settings) -> Result<&Owner> {
    placement
        .owner
        .as_ref()
        .filter(|_| placement.datasets.is_empty() && placement.pools.is_empty())
        .ok_or(Error::InvalidArgument(
            "object owner freeze requires one dedicated owner scope",
        ))
}

pub(super) fn load_freeze_state(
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

pub(super) fn source_state(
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

pub(super) fn dedicated_binding(placement: &Settings, epoch: u64) -> Result<Vec<u8>> {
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
    embedded: &BTreeMap<ShardId, &pool::Pool>,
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
