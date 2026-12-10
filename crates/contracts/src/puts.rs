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
pub struct BufferedPut {
    owner: Arc<dyn ObjectService>,
    dataset: DatasetId,
    key: String,
    length: usize,
    memory: Box<dyn Any + Send>,
    guard: Option<Box<dyn BufferedPutGuard>>,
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
            length,
            memory,
            guard: None,
        }
    }

    pub fn matches(&self, dataset: DatasetId, key: &str, length: usize) -> bool {
        self.dataset == dataset && self.key == key && self.length == length
    }

    pub fn guarded(mut self, guard: Box<dyn BufferedPutGuard>) -> Result<Self> {
        if self.guard.is_some() {
            return Err(Error::Corruption("buffered PUT is already admitted".into()));
        }
        self.guard = Some(guard);
        Ok(self)
    }

    /// Rebind a prepared buffered PUT to an outer translating [`ObjectService`] and its logical
    /// key while preserving the inner memory reservation and any attached admission guard.
    pub fn rebind(
        mut self,
        owner: Arc<dyn ObjectService>,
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
        self.owner = owner;
        self.key = logical_key;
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
            length,
            memory,
            guard,
        } = self;
        let input = VerifiedBufferedPut::new(data, length, memory)?;
        if let Some(guard) = &guard {
            guard.check()?;
        }
        let object = owner.put_verified_buffered(dataset, &key, input, condition, metadata)?;
        if object.dataset_id != dataset || object.key != key {
            return Err(Error::Corruption(
                "buffered PUT returned another object".into(),
            ));
        }
        Ok(object)
    }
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
/// Protocol handlers feed incoming body slices via [`PreparingPut::feed`] (CPU-only
/// hashing/framing) and invoke [`PreparingPut::publish`] once length, digest, and
/// protocol preconditions succeed, handing blocking durability work to a [`PutWorker`].
pub trait PreparingPut: Send {
    /// CPU-only preparation while receiving the body.
    fn feed(&mut self, bytes: &[u8]) -> Result<()>;
    /// Called only after length, digest and protocol checks have completed.
    fn publish<'a>(
        self: Box<Self>,
        put: VerifiedPut,
        worker: &'a dyn PutWorker,
    ) -> PutFuture<'a, ObjectInfo>;
}
