//! Durable selection of one Files Pool for the native root export.
use contracts::{ObjectService, StateCondition, StateMutation, StateStore};
use model::{DatasetId, Error, Result};
use pool::Pool;
use std::sync::Arc;

const SCOPE: &str = "files-placement";
const TARGET: &str = "target";
const PRIMARY: &str = "primary";

#[derive(Clone, Copy, Eq, PartialEq)]
struct Binding {
    pool: [u8; 16],
    dataset: DatasetId,
}

impl Binding {
    fn encode(self) -> [u8; 24] {
        let mut bytes = [0; 24];
        bytes[..16].copy_from_slice(&self.pool);
        bytes[16..].copy_from_slice(&self.dataset.0.to_be_bytes());
        bytes
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let bytes: &[u8; 24] = bytes
            .try_into()
            .map_err(|_| Error::Corruption("invalid Files Pool placement binding".into()))?;
        let pool = bytes[..16].try_into().unwrap();
        let dataset = DatasetId(u64::from_be_bytes(bytes[16..].try_into().unwrap()));
        if pool == [0; 16] || dataset == pool::SYSTEM_DATASET {
            return Err(Error::Corruption(
                "invalid Files Pool placement identity".into(),
            ));
        }
        Ok(Self { pool, dataset })
    }
}

struct Records {
    store: Arc<dyn StateStore>,
    target: Option<Binding>,
    primary: Option<Binding>,
    epoch: u64,
}

impl Records {
    fn open(pool: &Pool) -> Result<Self> {
        let store = pool.protocol_records(SCOPE)?;
        let mut target = None;
        let mut primary = None;
        let mut epoch = 1;
        store.read_inline(&mut |load| {
            let bytes = load(TARGET)?;
            target = bytes.as_deref().map(Binding::decode).transpose()?;
            primary = load(PRIMARY)?.as_deref().map(Binding::decode).transpose()?;
            if let Some(witness) = placement::read_publication(load, TARGET, bytes.as_deref())? {
                if !target.is_some_and(|binding| binding.pool == witness.destination) {
                    return Err(Error::Corruption(
                        "Files Pool differs from the owner publication".into(),
                    ));
                }
                epoch = witness.epoch;
            }
            Ok(())
        })?;
        Ok(Self {
            store,
            target,
            primary,
            epoch,
        })
    }

    fn publish(&self, key: &str, binding: Binding) -> Result<()> {
        self.store.apply(&[StateMutation {
            key: key.into(),
            condition: StateCondition::Missing,
            value: Some(binding.encode().to_vec()),
        }])
    }
}

fn conflict(reason: &'static str) -> Error {
    Error::Conflict(reason.into())
}

/// A selected Files Pool cannot be used as an unrelated embedded owner.
pub(crate) fn ensure_unbound_target(pool: &Pool) -> Result<()> {
    let records = Records::open(pool)?;
    if records.primary.is_some() || records.target.is_some() {
        return Err(conflict("Pool already participates in Files placement"));
    }
    Ok(())
}

fn check_bindings(
    primary: &Pool,
    primary_records: &Records,
    target: &Pool,
    target_records: &Records,
    dataset: DatasetId,
) -> Result<[Binding; 2]> {
    if primary.id() == target.id() || dataset == pool::SYSTEM_DATASET {
        return Err(Error::InvalidArgument(
            "invalid independent Files Pool placement",
        ));
    }
    let forward = Binding {
        pool: target.id(),
        dataset,
    };
    let reverse = Binding {
        pool: primary.id(),
        dataset,
    };
    if primary_records.primary.is_some()
        || target_records.target.is_some()
        || primary_records.target.is_some_and(|entry| entry != forward)
        || target_records.primary.is_some_and(|entry| entry != reverse)
        || (primary_records.target.is_none() && target_records.primary.is_some())
    {
        return Err(conflict(
            "Files Pool placement does not match its durable binding",
        ));
    }
    Ok([forward, reverse])
}

/// Validate the exact already-enrolled pair without creating roles or opening file data.
pub(crate) fn verify(primary: &Pool, target: &Pool, dataset: DatasetId) -> Result<()> {
    let primary_records = Records::open(primary)?;
    let target_records = Records::open(target)?;
    check_bindings(primary, &primary_records, target, &target_records, dataset)?;
    if primary_records.target.is_none() || target_records.primary.is_none() {
        return Err(conflict("Files Pool placement is not completely enrolled"));
    }
    Ok(())
}

/// Cold cutover of one already enrolled root export. The durable forward route
/// is the final write, after the successor has verified its independent copy.
pub(crate) fn move_owner(
    primary: &Pool,
    source: &Pool,
    target: &Pool,
    dataset: DatasetId,
) -> Result<()> {
    if primary.id() == target.id() || primary.id() == source.id() || source.id() == target.id() {
        return Err(conflict("Files move requires three independent Pools"));
    }
    let records = Records::open(primary)?;
    let prior = Binding {
        pool: source.id(),
        dataset,
    };
    let next = Binding {
        pool: target.id(),
        dataset,
    };
    let reverse = Binding {
        pool: primary.id(),
        dataset,
    };
    if records.target == Some(next) {
        return verify(primary, target, dataset);
    }
    verify(primary, source, dataset)?;
    source.validate_cow_files_move(target, dataset)?;
    let recipient = Records::open(target)?;
    if recipient.target.is_some() || recipient.primary.is_some_and(|owner| owner != reverse) {
        return Err(conflict("Files destination belongs to another placement"));
    }
    if !target
        .objects()
        .list_objects(dataset, "", None, 1)?
        .objects
        .is_empty()
    {
        return Err(conflict(
            "Files destination dataset contains ordinary S3 objects",
        ));
    }
    if recipient.primary.is_none() {
        if target.contains_filesystem(dataset)?
            || !target
                .protocol_records(&format!("nfs-{}", dataset.0))?
                .list("", None, 1)?
                .keys
                .is_empty()
        {
            return Err(conflict("Files destination already contains dataset state"));
        }
        recipient.publish(PRIMARY, reverse)?;
    }

    let scope = format!("nfs-{}", dataset.0);
    let state = source.protocol_records(&scope)?;
    let export = source.files_export_identity(dataset)?;
    if nfs::frozen_handoff(state.clone(), export)
        .map_err(|error| Error::Backend(Box::new(error)))?
        .is_some()
    {
        return Err(conflict(
            "complete the frozen NFS handoff before a cold move",
        ));
    }
    source.move_cow_files_to(target, dataset)?;
    nfs::copy_cold_identity(state, target.protocol_records(&scope)?, export)
        .map_err(|error| Error::Backend(Box::new(error)))?;
    let publication = placement::PublishedOwner::new(prior.pool, records.epoch, next.pool)?;
    placement::publish_owner(
        records.store.as_ref(),
        TARGET.into(),
        StateCondition::Revision(model::ChunkId::from_bytes(&prior.encode())),
        next.encode().to_vec(),
        publication,
    )
}

/// Enroll an empty independent owner before opening the root filesystem. The primary
/// is always persisted first so an interrupted enrollment can complete only the same pair.
pub(crate) fn bind(
    primary: &Pool,
    target: Option<&Pool>,
    dataset: Option<DatasetId>,
) -> Result<()> {
    let primary_records = Records::open(primary)?;
    if primary_records.primary.is_some() {
        return Err(conflict(
            "an independent Files owner cannot serve as the primary Pool",
        ));
    }
    let Some(target) = target else {
        return if primary_records.target.is_some() {
            Err(conflict("the configured Files Pool is missing"))
        } else {
            Ok(())
        };
    };
    let dataset = dataset.ok_or(Error::InvalidArgument(
        "independent Files Pool requires an NFS dataset",
    ))?;
    let target_records = Records::open(target)?;
    let [forward, reverse] =
        check_bindings(primary, &primary_records, target, &target_records, dataset)?;
    if primary.contains_filesystem(dataset)?
        || (target_records.primary.is_none() && target.contains_filesystem(dataset)?)
    {
        return Err(conflict(
            "Files Pool placement cannot move an existing filesystem",
        ));
    }
    // Serving opens settle S3 approvals before reaching this check. Read the ordinary
    // namespace directly without entering a journal barrier or the shared Files adapter.
    for pool in [primary, target] {
        if !pool
            .objects()
            .list_objects(dataset, "", None, 1)?
            .objects
            .is_empty()
        {
            return Err(conflict(
                "Files Pool dataset already contains ordinary S3 objects",
            ));
        }
    }
    if primary_records.target.is_none() {
        primary_records.publish(TARGET, forward)?;
    }
    if target_records.primary.is_none() {
        target_records.publish(PRIMARY, reverse)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const DATASET: DatasetId = DatasetId(7);

    fn create(path: &Path) -> Result<Pool> {
        Pool::create_image(path, 64 << 20, volume::Limits::default())
    }

    #[test]
    fn interrupted_forward_binding_resumes_only_the_same_pair() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let primary_image = directory.path().join("primary");
        let owner_image = directory.path().join("owner");
        let primary = create(&primary_image)?;
        let target = create(&owner_image)?;
        let other = create(&directory.path().join("other"))?;
        let forward = Binding {
            pool: target.id(),
            dataset: DATASET,
        };
        Records::open(&primary)?.publish(TARGET, forward)?;
        assert!(verify(&primary, &target, DATASET).is_err());
        assert!(bind(&primary, None, None).is_err());
        assert!(bind(&primary, Some(&other), Some(DATASET)).is_err());
        assert!(bind(&primary, Some(&target), Some(DatasetId(8))).is_err());
        ensure_unbound_target(&other)?;
        drop((primary, target));

        let primary = Pool::open(&[primary_image], volume::Limits::default())?;
        let target = Pool::open(&[owner_image], volume::Limits::default())?;
        bind(&primary, Some(&target), Some(DATASET))?;
        verify(&primary, &target, DATASET)?;
        assert!(ensure_unbound_target(&target).is_err());
        assert!(ensure_unbound_target(&primary).is_err());
        assert!(bind(&target, None, Some(DATASET)).is_err());
        target.filesystem(DATASET, true)?;
        let generations = [
            primary.raw_store().generation()?,
            target.raw_store().generation()?,
        ];
        bind(&primary, Some(&target), Some(DATASET))?;
        assert_eq!(
            generations,
            [
                primary.raw_store().generation()?,
                target.raw_store().generation()?
            ]
        );
        assert!(!primary.contains_filesystem(DATASET)?);
        assert!(target.contains_filesystem(DATASET)?);
        Ok(())
    }

    #[test]
    fn existing_files_data_or_ordinary_objects_prevent_enrollment_without_binding() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let primary = create(&directory.path().join("primary"))?;
        let target = create(&directory.path().join("owner"))?;
        for (index, occupied) in [&primary, &target].into_iter().enumerate() {
            let dataset = DatasetId(10 + index as u64);
            occupied.filesystem(dataset, true)?;
            assert!(bind(&primary, Some(&target), Some(dataset)).is_err());
            ensure_unbound_target(&primary)?;
            ensure_unbound_target(&target)?;

            let dataset = DatasetId(20 + index as u64);
            occupied.user_objects().put_object_bytes(
                dataset,
                "ordinary",
                b"existing object",
                model::ObjectCondition::Missing,
                &[],
            )?;
            assert!(bind(&primary, Some(&target), Some(dataset)).is_err());
            ensure_unbound_target(&primary)?;
            ensure_unbound_target(&target)?;
        }
        Ok(())
    }
}
