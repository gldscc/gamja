//! Request ownership and worker handoff for the shared approval Store.
use super::Footprint;
use crate::{Files, Pool, SharedPool, block, files_approval as files, object_approval as s3};
use bytes::Bytes;
use contracts::{
    admission::Credit,
    block::{Access, Attachment, BlockAdmin, BlockOwner, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use filesystem::model::Attributes;
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, Result,
    io::{
        self, Class,
        trace::{self, Span, Stage, Trace},
    },
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::sync::oneshot;
use volume::{
    Limits,
    budget::MemoryLease,
    journal::approval::{Receipt, Work},
};

const SLOTS: usize = 64;
type FileCheck = Box<dyn Fn(&Attributes) -> filesystem::model::Result<()> + Send>;
type EpochCheck = Box<dyn FnOnce() -> Result<u64> + Send>;

pub enum Outcome {
    Complete,
    Object(Box<ObjectInfo>),
}

enum Action {
    Block(Arc<block::NativeBlockShard>, block::approval::Mutation),
    Flush(Arc<block::NativeBlockShard>, Access),
    Control(Arc<block::NativeBlockShard>, VolumeId, OwnerEpoch, Control),
    Files(Arc<Files>, Box<files::Mutation>, FileCheck),
    FileCommit(Arc<Files>, u64, u64, u32),
    Put(Box<s3::Mutation>, EpochCheck),
}

enum Control {
    Create(u64),
    Grant(Attachment),
    Revoke(Attachment),
    Delete,
}

impl Action {
    fn class(&self) -> Class {
        match self {
            Self::Block(..) | Self::Flush(..) => Class::Block,
            Self::Control(..) => Class::Control,
            Self::Files(..) | Self::FileCommit(..) => Class::Nfs,
            Self::Put(..) => Class::S3,
        }
    }
}

struct Reply {
    sender: oneshot::Sender<Result<Outcome>>,
    _credit: Option<Credit>,
    _memory: MemoryLease,
}

struct Job {
    action: Action,
    trace: Option<Arc<Trace>>,
    queued: Option<Span>,
    reply: Reply,
}

/// The server supplies its bounded mutation workers and checkpoint worker.
pub struct Runtime {
    bound: SharedPool<Job, SLOTS>,
}

impl Runtime {
    pub fn open(paths: &[PathBuf], limits: Limits) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            bound: Pool::open_shared(paths, limits)?,
        }))
    }

    pub fn block_owner(self: &Arc<Self>, shard: ShardId) -> Block {
        Block {
            runtime: self.clone(),
            owner: Arc::new(block::NativeBlockShard::new(
                self.bound.pool.store.clone(),
                shard,
            )),
        }
    }

    pub fn admit_file(
        &self,
        dataset: DatasetId,
        inode: u64,
        offset: u64,
        bytes: usize,
        credit: Credit,
    ) -> Result<FileWrite<'_>> {
        let request = files::Request::new(dataset, inode, offset, bytes)?;
        let pending = self.admit(request.footprint(), Some(credit), 0)?;
        let files = self.bound.pool.filesystem(dataset, false)?;
        Ok(FileWrite {
            pending,
            request,
            files,
        })
    }

    /// Prior file writes already persisted their proofs by the time this runs.
    pub fn commit_file(
        &self,
        dataset: DatasetId,
        inode: u64,
        offset: u64,
        count: u32,
    ) -> Result<Completion> {
        let pending = self.admit(files::commit_barrier(dataset, inode), None, 0)?;
        let files = self.bound.pool.filesystem(dataset, false)?;
        pending.submit(Action::FileCommit(files, inode, offset, count), 0)
    }

    pub fn admit_put(
        &self,
        dataset: DatasetId,
        key: String,
        condition: ObjectCondition,
        metadata: Vec<u8>,
        credit: Credit,
    ) -> Result<Put<'_>> {
        let request = s3::Request::new(&self.bound.pool, dataset, key, condition, metadata)?;
        let pending = self.admit(request.footprint(), Some(credit), 0)?;
        Ok(Put { pending, request })
    }

    pub fn read_file(
        &self,
        dataset: DatasetId,
        inode: u64,
        offset: u64,
        output: &mut [u8],
        check: impl FnOnce(&Attributes) -> filesystem::model::Result<()>,
    ) -> Result<usize> {
        self.bound.shared.executor.require_healthy()?;
        let files = self.bound.pool.filesystem(dataset, false)?;
        self.bound
            .shared
            .files
            .read(&files, inode, offset, output, check)
    }

    pub fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.bound.shared.executor.require_healthy()?;
        self.bound
            .shared
            .objects
            .head(&self.bound.pool, dataset, key)
    }

    pub fn copy_object(
        &self,
        dataset: DatasetId,
        key: &str,
        output: &mut dyn std::io::Write,
    ) -> Result<ObjectInfo> {
        self.bound.shared.executor.require_healthy()?;
        self.bound
            .shared
            .objects
            .copy(&self.bound.pool, dataset, key, output)
    }

    fn admit(
        &self,
        footprint: Footprint,
        credit: Option<Credit>,
        copied_bytes: usize,
    ) -> Result<Pending<'_>> {
        let memory = self.bound.pool.store.reserve_memory(256 + copied_bytes)?;
        let receipt = self.bound.shared.executor.register(footprint)?;
        Ok(Pending {
            runtime: self,
            receipt: Some(receipt),
            trace: trace::current(),
            credit,
            memory: Some(memory),
        })
    }

    /// Completes one command. The response is sent after its footprint and
    /// journal lane have been released, so a follow-on request sees the new view.
    pub fn dispatch(&self, wait: Duration) -> Result<bool> {
        let executor = &self.bound.shared.executor;
        let mut reply = None;
        let result = catch_unwind(AssertUnwindSafe(|| {
            executor.dispatch(wait, |_, work| {
                let (job, publication) = match work {
                    Work::Barrier(job) => (job, None),
                    Work::Mutation(job, publication) => (job, Some(publication)),
                };
                reply = Some(job.reply);
                let pool = &self.bound.pool;
                let shared = &self.bound.shared;
                drop(job.queued);
                io::with_class(job.action.class(), || {
                    trace::with_trace(job.trace, || {
                        match (job.action, publication) {
                            (Action::Block(owner, mutation), Some(publication)) => {
                                mutation.approve(&owner, &shared.block, publication)?;
                            }
                            (Action::Files(files, mutation, check), Some(publication)) => {
                                mutation.approve(
                                    pool,
                                    &files,
                                    &shared.files,
                                    publication,
                                    check,
                                )?;
                            }
                            (Action::Put(mutation, epoch), Some(publication)) => {
                                return mutation
                                    .approve(pool, &shared.objects, publication, epoch)
                                    .map(|object| Outcome::Object(Box::new(object)));
                            }
                            (Action::Flush(owner, access), None) => {
                                block::approval::validate_barrier(&owner, &shared.block, access)?;
                            }
                            (Action::FileCommit(files, inode, offset, count), None) => {
                                files::validate_commit(&files, inode, offset, count)?;
                            }
                            (Action::Control(owner, volume, epoch, control), None) => {
                                match control {
                                    Control::Create(bytes) => owner.create(volume, epoch, bytes)?,
                                    Control::Grant(attachment) => owner.grant(volume, epoch, attachment)?,
                                    Control::Revoke(attachment) => owner.revoke(volume, epoch, attachment)?,
                                    Control::Delete => {
                                        while shared.block.has_pending_volume(owner.shard(), volume)? {
                                            if self.checkpoint(1)? == 0 {
                                                return Err(Error::Corruption("retired Block volume has no checkpointable approval".into()));
                                            }
                                        }
                                        owner.delete(volume, epoch)?;
                                    }
                                }
                            }
                            _ => {
                                return Err(Error::Corruption(
                                    "approval command and reservation differ".into(),
                                ));
                            }
                        }
                        Ok(Outcome::Complete)
                    })
                })
            })
        }));
        let result = match result {
            Ok(Ok(Some((_, outcome)))) => {
                let uncertain = matches!(outcome, Err(Error::OutcomeUnknown(_)));
                if let Some(reply) = reply {
                    let _ = reply.sender.send(outcome);
                }
                if uncertain {
                    self.reject_fenced();
                }
                return Ok(true);
            }
            Ok(Ok(None)) => return Ok(false),
            Ok(Err(error)) => error,
            Err(panic) => {
                self.reject_fenced();
                resume_unwind(panic);
            }
        };
        self.reject_fenced();
        Err(result)
    }

    fn reject_fenced(&self) {
        self.bound.shared.executor.reject_undispatched(|job| {
            let _ = job.reply.sender.send(Err(Error::Conflict(
                "request did not reach approval before its Store was fenced".into(),
            )));
        });
    }

    pub fn checkpoint(&self, maximum: usize) -> Result<usize> {
        io::with_class(Class::Background, || {
            Ok(self.bound.checkpoint(maximum)?.count())
        })
    }

    pub fn close_admission(&self) -> Result<()> {
        self.bound.shared.executor.close_admission()
    }

    pub fn is_closed_and_idle(&self) -> Result<bool> {
        self.bound.shared.executor.is_closed_and_idle()
    }

    /// The server closes ingress and joins the worker set before calling drain.
    pub fn drain(mut self, timeout: Duration) -> Result<u64> {
        self.bound.shared.executor.require_healthy()?;
        if !self.is_closed_and_idle()? {
            return Err(Error::Conflict(
                "approval workers must settle before draining".into(),
            ));
        }
        while self.checkpoint(1)? != 0 {}
        self.bound.shared.executor.drain(timeout)
    }
}

struct Pending<'a> {
    runtime: &'a Runtime,
    receipt: Option<Receipt>,
    trace: Option<Arc<Trace>>,
    credit: Option<Credit>,
    memory: Option<MemoryLease>,
}

impl Pending<'_> {
    fn submit(mut self, action: Action, validator_bytes: usize) -> Result<Completion> {
        let (sender, receiver) = oneshot::channel();
        let mut memory = self.memory.take().expect("pending request has memory");
        memory.resize(memory.bytes().saturating_add(validator_bytes))?;
        let trace = self.trace.take();
        let queued = trace.as_ref().map(|trace| trace.span(Stage::ApprovalQueue));
        let envelope = Job {
            action,
            trace,
            queued,
            reply: Reply {
                sender,
                _credit: self.credit.take(),
                _memory: memory,
            },
        };
        let executor = &self.runtime.bound.shared.executor;
        let receipt = self.receipt.expect("pending request has receipt");
        if matches!(
            envelope.action,
            Action::Flush(..) | Action::Control(..) | Action::FileCommit(..)
        ) {
            executor.barrier(receipt, envelope)?;
        } else {
            executor.prepared(receipt, envelope)?;
        }
        self.receipt = None;
        Ok(Completion(receiver))
    }
}

impl Drop for Pending<'_> {
    fn drop(&mut self) {
        if let Some(receipt) = self.receipt {
            let _ = self.runtime.bound.shared.executor.cancel(receipt);
        }
    }
}

pub struct Completion(oneshot::Receiver<Result<Outcome>>);

impl Completion {
    pub async fn wait(self) -> Result<Outcome> {
        self.0.await.map_err(|_| result_lost())?
    }

    fn blocking_wait(self) -> Result<()> {
        match self.0.blocking_recv().map_err(|_| result_lost())?? {
            Outcome::Complete => Ok(()),
            Outcome::Object(_) => Err(Error::Corruption(
                "unexpected S3 response for Block request".into(),
            )),
        }
    }
}

fn result_lost() -> Error {
    Error::OutcomeUnknown("shared approval worker did not return an outcome".into())
}

pub struct FileWrite<'a> {
    pending: Pending<'a>,
    request: files::Request,
    files: Arc<Files>,
}

impl FileWrite<'_> {
    pub fn submit(
        self,
        body: Bytes,
        check: impl Fn(&Attributes) -> filesystem::model::Result<()> + Send + 'static,
    ) -> Result<Completion> {
        let validator_bytes = size_of_val(&check);
        self.pending.submit(
            Action::Files(
                self.files,
                Box::new(self.request.prepare(body)?),
                Box::new(check),
            ),
            validator_bytes,
        )
    }
}

pub struct Put<'a> {
    pending: Pending<'a>,
    request: s3::Request,
}

impl Put<'_> {
    pub fn submit(
        self,
        body: &Bytes,
        epoch: impl FnOnce() -> Result<u64> + Send + 'static,
    ) -> Result<Completion> {
        let mutation = self
            .request
            .prepare(&self.pending.runtime.bound.pool, body)?;
        let validator_bytes = size_of_val(&epoch);
        self.pending.submit(
            Action::Put(Box::new(mutation), Box::new(epoch)),
            validator_bytes,
        )
    }
}

/// The Block RPC worker retains its request credit over this synchronous call.
pub struct Block {
    runtime: Arc<Runtime>,
    owner: Arc<block::NativeBlockShard>,
}

pub struct BlockWrite<'a> {
    block: &'a Block,
    pending: Pending<'a>,
    request: block::approval::Request,
}

impl BlockWrite<'_> {
    pub fn submit(self, body: Bytes) -> Result<Completion> {
        self.block.submit(self.pending, self.request, Some(body))
    }
}

impl Block {
    pub fn admit_write(
        &self,
        access: Access,
        offset: u64,
        bytes: usize,
        credit: Credit,
    ) -> Result<BlockWrite<'_>> {
        let request = block::approval::Request::new(access, offset, bytes)?;
        let pending = self.runtime.admit(request.footprint(), Some(credit), 0)?;
        Ok(BlockWrite {
            block: self,
            pending,
            request,
        })
    }

    fn submit(
        &self,
        pending: Pending<'_>,
        request: block::approval::Request,
        body: Option<Bytes>,
    ) -> Result<Completion> {
        let mutation = request.prepare(&self.owner, body)?;
        pending.submit(Action::Block(self.owner.clone(), mutation), 0)
    }
}

impl BlockOwner for Block {
    fn max_io_bytes(&self) -> usize {
        self.owner.max_io_bytes()
    }

    fn read(&self, access: Access, offset: u64, output: &mut [u8]) -> Result<()> {
        self.runtime.bound.shared.executor.require_healthy()?;
        self.runtime
            .bound
            .shared
            .block
            .read(&self.owner, access, offset, output)
    }

    fn write(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        let request = block::approval::Request::new(access, offset, input.len())?;
        let pending = self.runtime.admit(request.footprint(), None, input.len())?;
        self.submit(pending, request, Some(Bytes::copy_from_slice(input)))?
            .blocking_wait()
    }

    fn write_buffered(&self, access: Access, offset: u64, input: Bytes) -> Result<()> {
        let request = block::approval::Request::new(access, offset, input.len())?;
        let pending = self.runtime.admit(request.footprint(), None, 0)?;
        self.submit(pending, request, Some(input))?.blocking_wait()
    }

    fn discard(&self, access: Access, offset: u64, bytes: usize) -> Result<()> {
        let request = block::approval::Request::new(access, offset, bytes)?;
        let pending = self.runtime.admit(request.footprint(), None, 0)?;
        self.submit(pending, request, None)?.blocking_wait()
    }

    fn flush(&self, access: Access) -> Result<()> {
        self.runtime
            .admit(block::approval::barrier(access), None, 0)?
            .submit(Action::Flush(self.owner.clone(), access), 0)?
            .blocking_wait()
    }
}

impl Block {
    fn control(&self, volume: VolumeId, epoch: OwnerEpoch, control: Control) -> Result<()> {
        self.runtime
            .admit(
                block::approval::volume_barrier(self.owner.shard(), volume),
                None,
                0,
            )?
            .submit(
                Action::Control(self.owner.clone(), volume, epoch, control),
                0,
            )?
            .blocking_wait()
    }
}

impl BlockAdmin for Block {
    fn shard(&self) -> ShardId {
        self.owner.shard()
    }

    fn pool_id(&self) -> [u8; 16] {
        self.owner.pool_id()
    }

    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> Result<()> {
        self.control(volume, epoch, Control::Create(bytes))
    }

    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.control(volume, epoch, Control::Grant(attachment))
    }

    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, attachment: Attachment) -> Result<()> {
        self.control(volume, epoch, Control::Revoke(attachment))
    }

    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> Result<()> {
        self.control(volume, epoch, Control::Delete)
    }
}

#[cfg(test)]
mod tests;
