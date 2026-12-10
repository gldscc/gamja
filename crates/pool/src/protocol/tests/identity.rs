//! Scoped writes keep the publisher chosen at preparation and expose only the exact object.
use super::{NoopWorker, SpyMode, SpyObjects, SpyReservation, object_info, poll_ready};
use crate::protocol::{SYSTEM_DATASET, ScopedObjects};
use contracts::{
    ObjectService,
    puts::{
        BufferedPut, PreparingPut, PutFuture, PutPreparation, PutWorker, VerifiedBufferedPut,
        VerifiedPut,
    },
};
use model::*;
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

/// A routing service that prepares a plan owned by the resolved destination and would resolve
/// the route again (to a different destination) on any direct publication.
struct Router {
    resolved: Arc<SpyObjects>,
    direct_publications: AtomicUsize,
}

impl ObjectService for Router {
    fn prepare_put(
        self: Arc<Self>,
        d: DatasetId,
        k: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        Arc::clone(&self.resolved).prepare_put(d, k, bytes)
    }
    fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
        Err(Error::NotFound)
    }
    fn put_object(
        &self,
        _: DatasetId,
        _: &str,
        _: &mut dyn Read,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<model::PutOutcome> {
        Err(Error::Conflict("route changed".into()))
    }
    fn put_verified_buffered(
        &self,
        _: DatasetId,
        _: &str,
        _: VerifiedBufferedPut,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<model::PutOutcome> {
        self.direct_publications.fetch_add(1, Ordering::SeqCst);
        Err(Error::Conflict("route changed".into()))
    }
    fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
        Err(Error::NotFound)
    }
    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
        Ok(())
    }
    fn list_objects(&self, _: DatasetId, _: &str, _: Option<&str>, _: usize) -> Result<ObjectPage> {
        Ok(ObjectPage {
            objects: Vec::new(),
            next_cursor: None,
        })
    }
    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
}

#[test]
fn scoped_buffered_publication_keeps_the_publisher_selected_at_preparation() {
    let resolved = SpyObjects::new(SpyMode::Buffered {
        token: 5,
        guard_fail: Some(false),
    });
    let router = Arc::new(Router {
        resolved: Arc::clone(&resolved),
        direct_publications: AtomicUsize::new(0),
    });
    let inner: Arc<dyn ObjectService> = Arc::new(ScopedObjects::new(router.clone(), "a").unwrap());
    let outer: Arc<dyn ObjectService> = Arc::new(ScopedObjects::new(inner, "b").unwrap());
    let Some(PutPreparation::Buffered(plan)) = Arc::clone(&outer)
        .prepare_put(SYSTEM_DATASET, "obj", 8)
        .unwrap()
    else {
        panic!("expected native buffered preparation");
    };
    assert!(plan.matches(SYSTEM_DATASET, "obj", 8));
    assert!(!plan.matches(SYSTEM_DATASET, "b/obj", 8));
    assert!(!plan.matches(SYSTEM_DATASET, "a/b/obj", 8));

    let object = plan
        .publish(vec![3; 8], ObjectCondition::Missing, b"m")
        .unwrap();
    assert_eq!(
        (object.dataset_id, object.key.as_str()),
        (SYSTEM_DATASET, "obj")
    );
    assert_eq!(router.direct_publications.load(Ordering::SeqCst), 0);
    assert_eq!(resolved.put_buffered_calls.load(Ordering::SeqCst), 1);
    assert_eq!(resolved.guard_checks.load(Ordering::SeqCst), 1);
    assert!(resolved.reservation_matched.load(Ordering::SeqCst));
}

/// Returns a descriptor for a configurable object on every write path.
struct Forger {
    dataset: DatasetId,
    key: &'static str,
}

impl Forger {
    fn object(&self, size: usize) -> ObjectInfo {
        object_info(self.dataset, self.key.to_owned(), size as u64, Vec::new())
    }
}

struct ForgedIngest(ObjectInfo);

impl PreparingPut for ForgedIngest {
    fn ingest<'a>(
        &'a mut self,
        _: &'a [u8],
        control: &'a contracts::upload::UploadControl,
    ) -> PutFuture<'a, ()> {
        Box::pin(async move {
            control.check()?;
            Ok(())
        })
    }
    fn publish<'a>(
        self: Box<Self>,
        _: VerifiedPut,
        _: &'a dyn PutWorker,
    ) -> PutFuture<'a, model::PutOutcome> {
        Box::pin(async move {
            Ok(model::PutOutcome::Committed {
                stored_bytes: self.0.size,
                info: self.0,
            })
        })
    }
}

impl ObjectService for Forger {
    fn prepare_put(
        self: Arc<Self>,
        _: DatasetId,
        _: &str,
        bytes: usize,
    ) -> Result<Option<PutPreparation>> {
        Ok(Some(PutPreparation::Ingest(Box::new(ForgedIngest(
            self.object(bytes),
        )))))
    }
    fn head_object(&self, _: DatasetId, _: &str) -> Result<ObjectInfo> {
        Err(Error::NotFound)
    }
    fn put_object(
        &self,
        _: DatasetId,
        _: &str,
        input: &mut dyn Read,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<model::PutOutcome> {
        let mut body = Vec::new();
        input.read_to_end(&mut body)?;
        {
            let info = self.object(body.len());
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }
    }
    fn put_object_bytes(
        &self,
        _: DatasetId,
        _: &str,
        input: &[u8],
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<model::PutOutcome> {
        {
            let info = self.object(input.len());
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }
    }
    fn put_verified_buffered(
        &self,
        _: DatasetId,
        _: &str,
        input: VerifiedBufferedPut,
        _: ObjectCondition,
        _: &[u8],
    ) -> Result<model::PutOutcome> {
        {
            let info = self.object(input.as_slice().len());
            Ok(model::PutOutcome::Committed {
                stored_bytes: info.size,
                info,
            })
        }
    }
    fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> Result<()> {
        Err(Error::NotFound)
    }
    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> Result<()> {
        Ok(())
    }
    fn list_objects(&self, _: DatasetId, _: &str, _: Option<&str>, _: usize) -> Result<ObjectPage> {
        Ok(ObjectPage {
            objects: Vec::new(),
            next_cursor: None,
        })
    }
    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> Result<()> {
        Ok(())
    }
}

/// Every scoped write path for `t/obj` in dataset 7, returning the scoped result.
fn scoped_writes(forger: Forger) -> Vec<Result<model::PutOutcome>> {
    let scoped = Arc::new(ScopedObjects::tenant(Arc::new(forger), "t").unwrap());
    let d = DatasetId(7);
    let buffer = || VerifiedBufferedPut::new(vec![1; 4], 4, Box::new(SpyReservation(0))).unwrap();
    let Some(PutPreparation::Ingest(ingest)) =
        Arc::clone(&scoped).prepare_put(d, "obj", 4).unwrap()
    else {
        panic!("expected ingest preparation");
    };
    let verified = VerifiedPut {
        condition: ObjectCondition::Any,
        metadata: Vec::new(),
        hold: Box::new(()),
    };
    vec![
        scoped.put_object(d, "obj", &mut &b"data"[..], ObjectCondition::Any, &[]),
        scoped.put_object_bytes(d, "obj", b"data", ObjectCondition::Any, &[]),
        scoped.put_verified_buffered(d, "obj", buffer(), ObjectCondition::Any, &[]),
        poll_ready(ingest.publish(verified, &NoopWorker)),
    ]
}

#[test]
fn scoped_writes_reject_prefix_preserving_descriptors_for_another_object() {
    for result in scoped_writes(Forger {
        dataset: DatasetId(7),
        key: "t/obj",
    }) {
        let object = result.unwrap().into_info();
        assert_eq!(
            (object.dataset_id, object.key.as_str()),
            (DatasetId(7), "obj")
        );
    }
    for (dataset, key) in [
        (DatasetId(8), "t/obj"),
        (DatasetId(7), "t/sibling"),
        (DatasetId(7), "t/obj/child"),
    ] {
        for result in scoped_writes(Forger { dataset, key }) {
            assert!(
                matches!(result, Err(Error::Corruption(_))),
                "{dataset:?} {key}"
            );
        }
    }
}

#[test]
fn buffered_publication_rejects_another_object_at_every_view() {
    let forger = Arc::new(Forger {
        dataset: DatasetId(7),
        key: "t/sibling",
    });
    let plan = BufferedPut::new(
        forger,
        DatasetId(7),
        "t/obj".to_owned(),
        4,
        Box::new(SpyReservation(0)),
    )
    .viewed(
        Arc::new(ScopedObjects::tenant(SpyObjects::new(SpyMode::None), "t").unwrap()),
        DatasetId(7),
        "t/obj",
        "obj".to_owned(),
        4,
    )
    .unwrap();
    assert!(matches!(
        plan.publish(vec![1; 4], ObjectCondition::Any, &[]),
        Err(Error::Corruption(_))
    ));
}
