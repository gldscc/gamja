//! Local preparation and storage worker admission for bounded uploads.
use bytes::Bytes;
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, Result};
use std::{any::Any, future::Future, pin::Pin, sync::Arc};

use crate::ObjectService;

pub enum PutPreparation {
    Ingest(Box<dyn PreparingPut>),
    Buffered(BufferedPut),
}

/// A bound local destination and its exact body reservation, acquired before receiving the body.
///
/// The publisher (`owner`) and its physical `key` are fixed at preparation: outer translating
/// services stack [`BufferedPutView`]s instead of re-resolving the destination at publication.
pub struct BufferedPut {
    owner: Arc<dyn ObjectService>,
    dataset: DatasetId,
    key: String,
    views: Vec<(Arc<dyn BufferedPutView>, String)>,
    length: usize,
    memory: Box<dyn Any + Send>,
    guard: Option<Box<dyn BufferedPutGuard>>,
}

/// Outer key translation stacked over a prepared [`BufferedPut`].
pub trait BufferedPutView: Send + Sync {
    /// Translate the inner layer's exact published descriptor into this layer's logical one.
    fn descriptor(&self, object: ObjectInfo) -> Result<ObjectInfo>;
}

/// Final admission check attached to a [`BufferedPut`] prior to durable publication.
///
/// Invoked synchronously right before entering [`ObjectService::put_verified_buffered`]
/// so route-level fencing or quota revocation can reject stale buffered uploads cleanly.
pub trait BufferedPutGuard: Send {
    /// Check the admitted route immediately before entering its existing durable publisher.
    fn check(&self) -> Result<()>;
}

impl BufferedPut {
    pub fn new(
        owner: Arc<dyn ObjectService>,
        dataset: DatasetId,
        key: String,
        length: usize,
        memory: Box<dyn Any + Send>,
    ) -> Self {
        Self {
            owner,
            dataset,
            key,
            views: Vec::new(),
            length,
            memory,
            guard: None,
        }
    }

    /// The key seen by the outermost service that prepared this PUT.
    fn logical_key(&self) -> &str {
        self.views.last().map_or(&self.key, |(_, key)| key)
    }

    pub fn matches(&self, dataset: DatasetId, key: &str, length: usize) -> bool {
        self.dataset == dataset && self.logical_key() == key && self.length == length
    }

    pub fn guarded(mut self, guard: Box<dyn BufferedPutGuard>) -> Result<Self> {
        if self.guard.is_some() {
            return Err(Error::Corruption("buffered PUT is already admitted".into()));
        }
        self.guard = Some(guard);
        Ok(self)
    }

    /// Expose a prepared PUT under an outer translating service's logical key. The original
    /// publisher, physical key, reservation and admission guard stay bound to the plan.
    pub fn viewed(
        mut self,
        view: Arc<dyn BufferedPutView>,
        dataset: DatasetId,
        expected_key: &str,
        logical_key: String,
        length: usize,
    ) -> Result<Self> {
        if !self.matches(dataset, expected_key, length) {
            return Err(Error::Corruption(
                "prepared PUT belongs to another request".into(),
            ));
        }
        self.views.push((view, logical_key));
        Ok(self)
    }

    pub fn publish(
        self,
        data: Vec<u8>,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let Self {
            owner,
            dataset,
            key,
            views,
            length,
            memory,
            guard,
        } = self;
        let input = VerifiedBufferedPut::new(data, length, memory)?;
        if let Some(guard) = &guard {
            guard.check()?;
        }
        let mut object = owner
            .put_verified_buffered(dataset, &key, input, condition, metadata)?
            .into_info();
        let mut expected = key.as_str();
        for (view, logical_key) in &views {
            published(&object, dataset, expected)?;
            object = view.descriptor(object)?;
            expected = logical_key;
        }
        published(&object, dataset, expected)?;
        Ok(object)
    }
}

fn published(object: &ObjectInfo, dataset: DatasetId, key: &str) -> Result<()> {
    if object.dataset_id != dataset || object.key != key {
        return Err(Error::Corruption(
            "buffered PUT returned another object".into(),
        ));
    }
    Ok(())
}

/// Complete bytes from a protocol's verified PUT, with the original bounded reservation.
pub struct VerifiedBufferedPut {
    data: Vec<u8>,
    memory: Box<dyn Any + Send>,
}

impl VerifiedBufferedPut {
    pub fn new(data: Vec<u8>, reserved: usize, memory: Box<dyn Any + Send>) -> Result<Self> {
        let input = Self { data, memory };
        if input.data.is_empty()
            || input.data.len() != reserved
            || input.data.capacity() > crate::MAX_BUFFERED_PUT_BYTES
            || input.data.capacity() > reserved
        {
            return Err(Error::InvalidArgument(
                "verified PUT buffer exceeds its reservation".into(),
            ));
        }
        Ok(input)
    }

    pub fn reservation<T: Any>(&self) -> Option<&T> {
        self.memory.downcast_ref()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub fn into_bytes(self) -> Bytes {
        Bytes::from_owner(self)
    }
}

impl AsRef<[u8]> for VerifiedBufferedPut {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

pub type PutFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T>> + Send + 'a>>;
pub type PutWork = Box<dyn FnOnce() + Send>;

/// Bounded asynchronous executor used to offload blocking storage publish work.
///
/// Implementations bound concurrency and prevent synchronous storage I/O from stalling
/// async protocol reactor threads during [`PreparingPut::publish`].
pub trait PutWorker: Sync {
    fn run(&self, work: PutWork) -> PutFuture<'_, ()>;
}

pub struct VerifiedPut {
    pub condition: ObjectCondition,
    pub metadata: Vec<u8>,
    /// Carry the gateway quota and route admission through actual storage completion.
    pub hold: Box<dyn Send>,
}

/// Incremental upload preparation state machine for streaming object ingest.
///
/// Protocol handlers asynchronously admit incoming body slices via [`PreparingPut::ingest`],
/// then perform CPU-only hashing/framing in the implementation. They invoke
/// [`PreparingPut::publish`] once length, digest, and protocol preconditions succeed,
/// handing blocking durability work to a [`PutWorker`].
pub trait PreparingPut: Send {
    /// Async ingress boundary: await any bandwidth budget before CPU-only
    /// preparation; implementations must not block the reactor.
    fn ingest<'a>(
        &'a mut self,
        bytes: &'a [u8],
        control: &'a crate::upload::UploadControl,
    ) -> PutFuture<'a, ()>;
    /// Called only after length, digest and protocol checks have completed.
    fn publish<'a>(
        self: Box<Self>,
        put: VerifiedPut,
        worker: &'a dyn PutWorker,
    ) -> PutFuture<'a, model::PutOutcome>;
}
