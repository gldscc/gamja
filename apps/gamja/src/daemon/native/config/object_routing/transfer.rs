//! Durable offline transfer of a checkpointed object owner.
use super::*;

mod signed;
pub(crate) use signed::{activate, authorize, probe_remote, verify_remote};

const CLAIM_KEY: &str = "transfer-claim";
const ACTIVATION_KEY: &str = "activation";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct ActivationReceipt {
    prepared: PreparedCopyReceipt,
    epoch: u64,
}

pub(super) fn require_copy_source(records: &dyn StateStore) -> Result<()> {
    if records.load(PREPARED_COPY_KEY)?.is_some() || records.load(CLAIM_KEY)?.is_some() {
        return Err(Error::Conflict(
            "prepared or transferred object owner cannot prepare another copy".into(),
        ));
    }
    Ok(())
}

pub(super) fn freeze(records: &dyn StateStore, changes: [StateMutation; 2]) -> Result<()> {
    if let Some(activation) = records.load(ACTIVATION_KEY)? {
        let [binding, seal] = changes;
        records.apply(&[
            binding,
            seal,
            change(ACTIVATION_KEY, Some(&activation), None),
        ])
    } else {
        records.apply(&changes)
    }
}

pub(super) fn decode_prepared(
    bytes: &[u8],
    source: FreezeReceipt,
    destination: &pool::Pool,
) -> Result<PreparedCopyReceipt> {
    let prepared = serde_json::from_slice(bytes)
        .map_err(|_| Error::Corruption("invalid prepared object copy record".into()))?;
    validate_destination(prepared, source, destination)?;
    Ok(prepared)
}

fn validate_prepared(
    prepared: PreparedCopyReceipt,
    source: FreezeReceipt,
    generation: Option<u64>,
) -> Result<()> {
    if !matches!(prepared.version, 1 | 2)
        || (prepared.version == 1 && source.store_instance.is_some())
        || (prepared.version == 2
            && (prepared.copy_id == source.source_store() || prepared.copy_id == source.pool))
        || prepared.source != source
        || prepared.copy_id == [0; 16]
        || prepared.destination_generation <= source.cut_generation
        || generation.is_some_and(|generation| prepared.destination_generation >= generation)
    {
        return Err(Error::Corruption(
            "invalid prepared object copy record".into(),
        ));
    }
    Ok(())
}

fn validate_destination(
    prepared: PreparedCopyReceipt,
    source: FreezeReceipt,
    destination: &pool::Pool,
) -> Result<()> {
    validate_prepared(
        prepared,
        source,
        Some(destination.raw_store().generation()?),
    )?;
    let expected = if prepared.version == 2 {
        prepared.copy_id
    } else {
        source.pool
    };
    if destination.object_store_instance()? != expected {
        return Err(Error::Conflict(
            "object activation belongs to another Store instance".into(),
        ));
    }
    Ok(())
}

/// Select one verified destination on the frozen source before publishing a new epoch there.
pub(crate) fn transfer(
    prior: &Settings,
    source: &pool::Pool,
    next: &Settings,
    destination: &pool::Pool,
) -> Result<ActivationReceipt> {
    if dedicated_binding(next, prior.epoch)? != dedicated_binding(prior, prior.epoch)? {
        return Err(Error::Conflict(
            "destination object owner differs from the frozen scope".into(),
        ));
    }
    let records = destination.protocol_records(BINDING_SCOPE)?;
    let (receipt, changes) = destination_change(next, destination, records.as_ref())?;
    claim(prior, source, &receipt, changes.is_some())?;
    if let Some(changes) = changes {
        records.apply(&changes)?;
    }
    Ok(receipt)
}

fn claim(
    prior: &Settings,
    source: &pool::Pool,
    receipt: &ActivationReceipt,
    new: bool,
) -> Result<()> {
    if prior.epoch.checked_add(1) != Some(receipt.epoch) {
        return Err(Error::InvalidArgument(
            "object owner transfer requires the next epoch",
        ));
    }
    let records = source.protocol_records(BINDING_SCOPE)?;
    let (_, frozen) = source_state(prior, source, prior.epoch, records.as_ref())?;
    let frozen = frozen
        .ok_or_else(|| Error::Conflict("source object owner is not durably frozen".into()))?;
    validate_prepared(receipt.prepared, frozen, None)?;
    if records.load(PREPARED_COPY_KEY)?.is_some() {
        return Err(Error::Conflict(
            "prepared object owner cannot claim a destination".into(),
        ));
    }
    let encoded = encode(receipt)?;
    match records.load(CLAIM_KEY)? {
        Some(existing) if existing.as_ref() == encoded => Ok(()),
        Some(_) => Err(Error::Conflict(
            "source is already claimed by another destination".into(),
        )),
        None if new => records.apply(&[change(CLAIM_KEY, None, Some(encoded))]),
        None => Err(Error::Conflict(
            "activated object owner has no matching source claim".into(),
        )),
    }
}

fn destination_change(
    next: &Settings,
    destination: &pool::Pool,
    records: &dyn StateStore,
) -> Result<(ActivationReceipt, Option<[StateMutation; 4]>)> {
    let previous = next
        .epoch
        .checked_sub(1)
        .filter(|epoch| *epoch != 0)
        .ok_or(Error::InvalidArgument(
            "object owner transfer requires the next epoch",
        ))?;
    let prior = dedicated_binding(next, previous)?;
    let desired = dedicated_binding(next, next.epoch)?;
    if records.load(CLAIM_KEY)?.is_some() {
        return Err(Error::Conflict(
            "destination has already transferred ownership".into(),
        ));
    }
    let (binding, frozen) = load_freeze_state(destination, records)?;
    let prepared = records.load(PREPARED_COPY_KEY)?;
    if let Some(active) = records.load(ACTIVATION_KEY)? {
        if binding.as_deref() != Some(desired.as_slice()) || prepared.is_some() || frozen.is_some()
        {
            return Err(Error::Conflict(
                "destination object activation differs from the requested scope".into(),
            ));
        }
        let receipt: ActivationReceipt = serde_json::from_slice(&active)
            .map_err(|_| Error::Corruption("invalid object owner activation".into()))?;
        let source = receipt.prepared.source;
        if receipt.epoch != next.epoch
            || source.epoch != previous
            || source.pool != destination.id()
            || source.binding_hash != ChunkId::from_bytes(&prior).0
        {
            return Err(Error::Conflict(
                "object activation refers to another frozen cut".into(),
            ));
        }
        validate_destination(receipt.prepared, source, destination)?;
        return Ok((receipt, None));
    }

    let frozen = frozen
        .ok_or_else(|| Error::Conflict("destination object owner is not durably frozen".into()))?;
    if frozen.epoch != previous || binding.as_deref() != Some(prior.as_slice()) {
        return Err(Error::Conflict(
            "destination object copy differs from the source freeze".into(),
        ));
    }
    let prepared = prepared.ok_or_else(|| {
        Error::Conflict("destination object copy has no verified preparation".into())
    })?;
    let receipt = ActivationReceipt {
        prepared: decode_prepared(&prepared, frozen, destination)?,
        epoch: next.epoch,
    };
    let seal = records
        .load(FREEZE_KEY)?
        .ok_or_else(|| Error::Corruption("destination freeze vanished".into()))?;
    Ok((
        receipt,
        Some([
            change(BINDING_KEY, binding.as_deref(), Some(desired)),
            change(FREEZE_KEY, Some(&seal), None),
            change(PREPARED_COPY_KEY, Some(&prepared), None),
            change(ACTIVATION_KEY, None, Some(encode(&receipt)?)),
        ]),
    ))
}

pub(crate) fn verify_rebased_copy(next: &Settings, destination: &pool::Pool) -> Result<()> {
    let records = destination.protocol_records(BINDING_SCOPE)?;
    let (_, changes) = destination_change(next, destination, records.as_ref())?;
    if changes.is_none() {
        return Err(Error::Conflict(
            "object owner copy is already active".into(),
        ));
    }
    verify_owner_copy_payloads(next, destination)
}

pub(super) fn activation_digest(
    settings: &Settings,
    pool: &pool::Pool,
) -> Result<Option<[u8; 32]>> {
    let records = pool.protocol_records(BINDING_SCOPE)?;
    if records.load(ACTIVATION_KEY)?.is_none() {
        return Ok(None);
    }
    let (receipt, changes) = destination_change(settings, pool, records.as_ref())?;
    if changes.is_some() {
        return Err(Error::Corruption(
            "object activation record conflicts with frozen state".into(),
        ));
    }
    Ok(Some(digest(&receipt)?))
}

fn digest(receipt: &ActivationReceipt) -> Result<[u8; 32]> {
    let mut proof = b"Gamja S3 active owner v1\0".to_vec();
    serde_json::to_writer(&mut proof, receipt).map_err(|error| Error::Backend(Box::new(error)))?;
    Ok(ChunkId::from_bytes(&proof).0)
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|error| Error::Backend(Box::new(error)))
}

fn change(key: &str, current: Option<&[u8]>, value: Option<Vec<u8>>) -> StateMutation {
    StateMutation {
        key: key.into(),
        condition: current.map_or(StateCondition::Missing, |bytes| {
            StateCondition::Revision(ChunkId::from_bytes(bytes))
        }),
        value,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use volume::{
        Limits,
        device::{FaultAction, FaultInjection},
    };

    fn owner(epoch: u64) -> Settings {
        serde_json::from_value(serde_json::json!({
            "epoch": epoch,
            "owner": {"bind": "127.0.0.1:0", "token_file": "peer.token", "dataset": 7, "start": ""}
        }))
        .unwrap()
    }

    #[test]
    fn destination_write_failure_leaves_exclusive_claim_recoverable() -> Result<()> {
        let root = tempfile::tempdir()?;
        let source_path = root.path().join("source.img");
        let copied_path = root.path().join("chosen");
        let other_path = root.path().join("other");
        let limits = Limits::default();
        let prior = owner(4);
        let next = owner(5);
        let source = pool::Pool::create_image(&source_path, 16 << 20, limits.clone())?;
        validate_bindings(Some(&prior), &source, &BTreeMap::new())?;
        let seal = freeze_source(&prior, &source, 4)?;
        drop(source);
        let source = pool::OfflinePool::open_for_object_owner_copy(
            std::slice::from_ref(&source_path),
            None,
            limits.clone(),
        )?;
        let copy = |path: &Path| {
            source
                .prepare_object_owner_copy(path, |pool| mark_prepared_copy(&seal, pool).map(|_| ()))
        };
        let copied = [copy(&copied_path)?];
        let alternate = [copy(&other_path)?];
        let destination =
            pool::OfflinePool::open_for_object_owner_transfer(&copied, None, limits.clone())?;
        fail_first_write(&source)?;
        assert!(transfer(&prior, &source, &next, &destination).is_err());
        assert!(
            destination
                .protocol_records(BINDING_SCOPE)?
                .load(ACTIVATION_KEY)?
                .is_none()
        );
        drop((destination, source));

        let source = pool::OfflinePool::open_for_object_owner_transfer(
            std::slice::from_ref(&source_path),
            None,
            limits.clone(),
        )?;
        assert!(
            source
                .protocol_records(BINDING_SCOPE)?
                .load(CLAIM_KEY)?
                .is_none()
        );
        let destination =
            pool::OfflinePool::open_for_object_owner_transfer(&copied, None, limits.clone())?;
        let store = destination.raw_store();
        fail_first_write(&destination)?;
        assert!(transfer(&prior, &source, &next, &destination).is_err());
        assert!(store.is_fenced());
        drop((store, destination, source));

        let source = pool::OfflinePool::open_for_object_owner_transfer(
            &[source_path],
            None,
            limits.clone(),
        )?;
        let destination =
            pool::OfflinePool::open_for_object_owner_transfer(&copied, None, limits.clone())?;
        let alternate =
            pool::OfflinePool::open_for_object_owner_transfer(&alternate, None, limits.clone())?;
        assert!(matches!(ensure_unfrozen(&source), Err(Error::Conflict(_))));
        assert!(matches!(
            ensure_unfrozen(&destination),
            Err(Error::Conflict(_))
        ));
        let source_generation = source.raw_store().generation()?;
        assert!(
            matches!(transfer(&prior, &source, &next, &alternate), Err(Error::Conflict(error)) if error.contains("already claimed"))
        );
        assert!(matches!(
            ensure_unfrozen(&alternate),
            Err(Error::Conflict(_))
        ));
        let receipt = transfer(&prior, &source, &next, &destination)?;
        assert_eq!(source.raw_store().generation()?, source_generation);
        let destination_generation = destination.raw_store().generation()?;
        assert_eq!(transfer(&prior, &source, &next, &destination)?, receipt);
        assert_eq!(
            destination.raw_store().generation()?,
            destination_generation
        );
        validate_bindings(Some(&next), &destination, &BTreeMap::new())?;
        assert!(matches!(
            validate_bindings(Some(&prior), &destination, &BTreeMap::new()),
            Err(Error::Conflict(_))
        ));

        assert_eq!(
            receipt.prepared.copy_id,
            destination.object_store_instance()?
        );
        assert_ne!(receipt.prepared.copy_id, alternate.object_store_instance()?);
        assert!(matches!(
            validate_destination(receipt.prepared, seal, &alternate),
            Err(Error::Conflict(_))
        ));
        let second_seal = freeze_source(&next, &destination, next.epoch)?;
        assert_eq!(second_seal.source_store(), receipt.prepared.copy_id);
        assert_eq!(
            source_freeze_receipt(&next, &destination, next.epoch)?,
            second_seal
        );
        let last = destination.prepare_object_owner_copy(&root.path().join("last"), |pool| {
            mark_prepared_copy(&second_seal, pool).map(|_| ())
        })?;
        let last = pool::OfflinePool::open_for_object_owner_transfer(&[last], None, limits)?;
        let final_owner = owner(6);
        let second = transfer(&next, &destination, &final_owner, &last)?;
        assert_eq!(second.prepared.copy_id, last.object_store_instance()?);
        assert_ne!(second.prepared.copy_id, receipt.prepared.copy_id);
        assert_eq!(last.id(), source.id());
        validate_bindings(Some(&final_owner), &last, &BTreeMap::new())?;
        Ok(())
    }

    #[test]
    fn source_claim_recovers_after_only_its_first_witness() -> Result<()> {
        let root = tempfile::tempdir()?;
        let image = root.path().join("source.img");
        let seed = root.path().join("seed.img");
        let paths = std::slice::from_ref(&image);
        let limits = Limits::default();
        let prior = owner(4);
        let source = pool::Pool::create_image(&image, 16 << 20, limits.clone())?;
        validate_bindings(Some(&prior), &source, &BTreeMap::new())?;
        let frozen = freeze_source(&prior, &source, 4)?;
        drop(source);
        let source = pool::OfflinePool::open_for_object_owner_copy(paths, None, limits.clone())?;
        let mut prepared = None;
        source.prepare_object_owner_copy(&root.path().join("destination"), |copy| {
            prepared = Some(mark_prepared_copy(&frozen, copy)?);
            Ok(())
        })?;
        let receipt = ActivationReceipt {
            prepared: prepared.unwrap(),
            epoch: 5,
        };
        drop(source);
        fs::copy(&image, &seed)?;

        let source =
            pool::OfflinePool::open_for_object_owner_transfer(paths, None, limits.clone())?;
        inject(&source, usize::MAX)?;
        let store = source.raw_store();
        let count = || {
            let io = store.telemetry().commit.io;
            (io.write_calls + io.flush_calls) as usize
        };
        let before = count();
        claim(&prior, &source, &receipt, true)?;
        let last = count() - before;
        assert!(last >= 4);
        drop((store, source));
        fs::copy(seed, &image)?;

        let source =
            pool::OfflinePool::open_for_object_owner_transfer(paths, None, limits.clone())?;
        // Fault injection uses the sequential witness path, so last - 1 stops before witness B.
        inject(&source, last - 1)?;
        assert!(matches!(
            claim(&prior, &source, &receipt, true),
            Err(Error::OutcomeUnknown(_))
        ));
        drop(source);
        assert!(
            pool::OfflinePool::open_for_object_owner_copy(paths, None, limits.clone()).is_err()
        );
        let source = pool::OfflinePool::open_for_object_owner_transfer(paths, None, limits)?;
        assert!(matches!(ensure_unfrozen(&source), Err(Error::Conflict(_))));
        let generation = source.raw_store().generation()?;
        let mut other = receipt;
        other.prepared.copy_id[0] ^= 1;
        assert!(matches!(
            claim(&prior, &source, &other, true),
            Err(Error::Conflict(_))
        ));
        claim(&prior, &source, &receipt, true)?;
        assert_eq!(source.raw_store().generation()?, generation);
        Ok(())
    }

    fn fail_first_write(pool: &pool::Pool) -> Result<()> {
        inject(pool, 1)
    }

    fn inject(pool: &pool::Pool, event: usize) -> Result<()> {
        let store = pool.raw_store();
        let mut tx = store.begin_write()?;
        tx.inject_fault(Some(FaultInjection {
            event,
            action: FaultAction::FailBefore,
        }))?;
        tx.abort()
    }
}
