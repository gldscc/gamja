//! Durable selection of one Files Pool for the native root export.
use contracts::{ObjectService, StateCondition, StateMutation, StateStore};
use model::{ChunkId, DatasetId, Error, Result};
use placement::PublishedOwner;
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
    publication: Option<PublishedOwner>,
}

impl Records {
    fn open(pool: &Pool) -> Result<Self> {
        let store = pool.protocol_records(SCOPE)?;
        let mut target = None;
        let mut primary = None;
        let mut publication = None;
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
                publication = Some(witness);
            }
            Ok(())
        })?;
        Ok(Self {
            store,
            target,
            primary,
            publication,
        })
    }

    fn publish(&self, key: &str, binding: Binding) -> Result<()> {
        self.store.apply(&[StateMutation {
            key: key.into(),
            condition: StateCondition::Missing,
            value: Some(binding.encode().to_vec()),
        }])
    }

    fn publish_move(&self, prior: Binding, next: Binding, owner: PublishedOwner) -> Result<()> {
        let prior = prior.encode();
        let witness_condition = self.publication.map_or(StateCondition::Missing, |owner| {
            StateCondition::Revision(ChunkId::from_bytes(&owner.encode(&prior)))
        });
        placement::publish_owner(
            self.store.as_ref(),
            TARGET.into(),
            StateCondition::Revision(ChunkId::from_bytes(&prior)),
            witness_condition,
            next.encode().to_vec(),
            owner,
        )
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
#[cfg(test)]
fn verify(primary: &Pool, target: &Pool, dataset: DatasetId) -> Result<()> {
    let primary_records = Records::open(primary)?;
    verify_enrolled(primary, &primary_records, target, dataset)
}

fn verify_enrolled(
    primary: &Pool,
    primary_records: &Records,
    target: &Pool,
    dataset: DatasetId,
) -> Result<()> {
    let target_records = Records::open(target)?;
    check_bindings(primary, primary_records, target, &target_records, dataset)?;
    if primary_records.target.is_none() || target_records.primary.is_none() {
        return Err(conflict("Files Pool placement is not completely enrolled"));
    }
    Ok(())
}

/// Cold cutover of one already enrolled root export. The durable forward route
/// is the final write, after the successor has verified its independent copy.
pub(crate) fn move_owner(
    primary: &Pool,
    source: &pool::OfflinePool,
    target: &pool::OfflinePool,
    dataset: DatasetId,
    expected: Option<PublishedOwner>,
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
        if !records.publication.is_some_and(|owner| {
            owner.source == prior.pool && expected.is_none_or(|expected| owner == expected)
        }) {
            return Err(conflict(
                "Files move differs from the durable owner publication",
            ));
        }
        return verify_enrolled(primary, &records, target, dataset);
    }
    let epoch = records.publication.map_or(1, |owner| owner.epoch);
    let publication = PublishedOwner::new(prior.pool, epoch, next.pool)?;
    if expected.is_some_and(|expected| expected != publication) {
        return Err(conflict(
            "Files move epoch differs from the durable owner epoch",
        ));
    }
    verify_enrolled(primary, &records, source, dataset)?;
    source.validate_files_move(target, dataset)?;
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
    source.move_files_to(target, dataset)?;
    nfs::copy_cold_identity(state, target.protocol_records(&scope)?, export)
        .map_err(|error| Error::Backend(Box::new(error)))?;
    records.publish_move(prior, next, publication)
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
    // Read the ordinary object namespace directly without entering the shared Files adapter.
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

    fn create_offline(path: &Path) -> Result<pool::OfflinePool> {
        drop(create(path)?);
        pool::OfflinePool::open(
            std::slice::from_ref(&path.to_path_buf()),
            None,
            volume::Limits::default(),
        )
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
    fn files_publication_fences_stale_witness_even_when_route_bytes_match() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let primary = create(&directory.path().join("primary"))?;
        let target = create_offline(&directory.path().join("target"))?;
        let source = create_offline(&directory.path().join("source"))?;
        bind(&primary, Some(&target), Some(DATASET))?;
        assert!(matches!(
            move_owner(&primary, &source, &target, DATASET, None),
            Err(Error::Conflict(message)) if message == "Files move differs from the durable owner publication"
        ));
        let initial = Records::open(&primary)?;
        let route = initial.target.expect("enrolled route");
        let current = PublishedOwner::new(source.id(), 1, target.id())?;
        initial.publish_move(route, route, current)?;

        let previously_current = Records::open(&primary)?;
        let advanced = PublishedOwner::new(source.id(), current.epoch, target.id())?;
        previously_current.publish_move(route, route, advanced)?;
        assert!(matches!(
            move_owner(&primary, &source, &target, DATASET, Some(current)),
            Err(Error::Conflict(message)) if message == "Files move differs from the durable owner publication"
        ));
        let generation = primary.raw_store().generation()?;
        let attempted_route = Binding {
            pool: [5; 16],
            dataset: DATASET,
        };
        let attempted = PublishedOwner::new(target.id(), 2, attempted_route.pool)?;
        for stale in [initial, previously_current] {
            assert!(matches!(
                stale.publish_move(route, attempted_route, attempted),
                Err(Error::Conflict(_))
            ));
        }

        let final_records = Records::open(&primary)?;
        assert!(final_records.target == Some(route));
        assert_eq!(final_records.publication, Some(advanced));
        assert_eq!(primary.raw_store().generation()?, generation);
        let unrelated_source = create_offline(&directory.path().join("unrelated"))?;
        assert!(matches!(
            move_owner(&primary, &unrelated_source, &target, DATASET, None),
            Err(Error::Conflict(message)) if message == "Files move differs from the durable owner publication"
        ));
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
