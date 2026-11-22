//! Two admitted sector requests can share the worker that was already scheduled.
use super::{Encoder, Operation, ResponseBody, reply_error, work};
use bytes::Bytes;
use contracts::admission::Credit;
use contracts::block::{Access, BlockOwner, ReadySectorWrite, SECTOR_BYTES, shared_approval_error};
use hyper::Response;
use model::{Error, Result, io::PairApproval};
use std::{
    sync::{Arc, Condvar, Mutex},
    time::Duration,
};
use tokio::sync::{Notify, oneshot};

#[derive(Default)]
pub(in crate::server) struct ReadyLane {
    offered: Mutex<Option<Batch>>,
    peer_ready: Condvar,
}

struct Batch {
    first: Job,
    second: Option<Job>,
}

struct Job {
    bytes: Vec<u8>,
    work: work::PreparedMessage,
    access: Access,
    offset: u64,
    reply: oneshot::Sender<Result<()>>,
}

impl Job {
    fn mark_ready(&self, dispatched: bool) {
        if let Some(trace) = self.work.trace()
            && self.bytes[self.bytes.len() - SECTOR_BYTES..]
                .iter()
                .any(|&byte| byte != 0)
        {
            trace.mark_block_ready(dispatched);
        }
    }
}

impl ReadyLane {
    pub(super) async fn submit(
        self: &Arc<Self>,
        owner: Arc<dyn BlockOwner>,
        checkpoint: Option<Arc<Notify>>,
        work: work::PreparedMessage,
        bytes: Vec<u8>,
        (access, offset): (Access, u64),
        execution: Option<work::ExecutionTicket>,
    ) -> Response<ResponseBody> {
        let trace = work.trace().cloned();
        if let Some(trace) = &trace {
            trace.set_operation(Operation::Write);
        }
        let (send, reply) = oneshot::channel();
        let job = Job {
            work,
            bytes,
            access,
            offset,
            reply: send,
        };
        self.schedule(job, owner, checkpoint, execution);
        let outcome = reply.await.unwrap_or_else(|_| {
            Err(Error::OutcomeUnknown(
                "Block approval worker ended without a result".into(),
            ))
        });
        let response = match outcome {
            Ok(()) => super::super::response(200, Bytes::from_static(&Encoder::EMPTY_SUCCESS)),
            Err(error) => reply_error(error),
        };
        work::observed_reply(response, trace.as_ref())
    }

    fn schedule(
        self: &Arc<Self>,
        job: Job,
        owner: Arc<dyn BlockOwner>,
        checkpoint: Option<Arc<Notify>>,
        execution: Option<work::ExecutionTicket>,
    ) {
        let mut slot = self.offered.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(batch) = slot.as_mut() {
            if batch.second.is_none()
                && ((batch.first.access == job.access && batch.first.offset != job.offset)
                    || (owner.accepts_cross_volume_ready_pairs()
                        && batch.first.access.shard == job.access.shard
                        && batch.first.access.volume != job.access.volume))
            {
                job.mark_ready(false);
                batch.second = Some(job);
                drop(slot);
                self.peer_ready.notify_one();
                return;
            }
            job.mark_ready(true);
            drop(slot);
            dispatch(execution, move |credit| {
                Batch {
                    first: job,
                    second: None,
                }
                .execute(credit, owner, checkpoint)
            });
        } else {
            job.mark_ready(false);
            *slot = Some(Batch {
                first: job,
                second: None,
            });
            drop(slot);
            let lane = self.clone();
            dispatch(execution, move |credit| {
                let mut slot = lane.offered.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(trace) = slot.as_ref().and_then(|batch| batch.first.work.trace()) {
                    trace.mark_block_peer_check();
                }
                // A peer can save an execution credit only in shared mode.
                if matches!(&credit, Ok(Some(_))) {
                    slot = lane
                        .peer_ready
                        .wait_timeout_while(slot, Duration::from_micros(50), |slot| {
                            slot.as_ref().is_some_and(|batch| batch.second.is_none())
                        })
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
                let batch = slot
                    .take()
                    .expect("scheduled Block offer belongs to this worker");
                if let Some(trace) = batch.first.work.trace() {
                    trace.mark_block_claimed();
                    if let Some(trace) = batch.second.as_ref().and_then(|job| job.work.trace()) {
                        trace.mark_block_claimed();
                    }
                }
                drop(slot);
                batch.execute(credit, owner, checkpoint);
            });
        }
    }
}

fn dispatch(
    execution: Option<work::ExecutionTicket>,
    task: impl FnOnce(Result<Option<Credit>>) + Send + 'static,
) {
    if let Some(ticket) = execution {
        tokio::spawn(async move {
            let credit = ticket.acquire().await.map(Some);
            tokio::task::spawn_blocking(move || task(credit));
        });
    } else {
        tokio::task::spawn_blocking(move || task(Ok(None)));
    }
}

impl Batch {
    fn execute(
        mut self,
        credit: Result<Option<Credit>>,
        owner: Arc<dyn BlockOwner>,
        checkpoint: Option<Arc<Notify>>,
    ) {
        let credit = match credit {
            Ok(credit) => credit,
            Err(error) => {
                if let Some(peer) = self.second {
                    let _ = peer.reply.send(Err(shared_approval_error(&error)));
                }
                let _ = self.first.reply.send(Err(error));
                return;
            }
        };
        if credit.is_some() {
            if self.second.as_ref().is_some_and(|job| job.work.expired()) {
                let peer = self.second.take().unwrap();
                let _ = peer.reply.send(Err(Error::ResourceExhausted(
                    "Block request deadline elapsed while waiting for execution".into(),
                )));
            } else if let Some(trace) = self.second.as_ref().and_then(|job| job.work.trace()) {
                trace.mark(model::io::trace::Stage::Admitted);
            }
        }
        self.run(credit, owner, checkpoint);
    }

    fn run(
        self,
        credit: Option<Credit>,
        owner: Arc<dyn BlockOwner>,
        checkpoint: Option<Arc<Notify>>,
    ) {
        let Job {
            work: mut first,
            bytes,
            access,
            offset,
            reply,
        } = self.first;
        let mut reply = Some(reply);
        let data = &bytes[bytes.len() - SECTOR_BYTES..];
        let (outcome, follower) = if let Some(Job {
            work: mut second,
            bytes,
            access: peer_access,
            offset: peer_at,
            reply: peer,
        }) = self.second
        {
            let peer_data = &bytes[bytes.len() - SECTOR_BYTES..];
            // Attribute shared device I/O to the leader, and retain both work permits.
            let paired = second.execute(|| {
                first.execute(|| {
                    owner.try_write_ready_pair(
                        [
                            ReadySectorWrite {
                                access,
                                offset,
                                bytes: data,
                            },
                            ReadySectorWrite {
                                access: peer_access,
                                offset: peer_at,
                                bytes: peer_data,
                            },
                        ],
                        &mut || {
                            if let Some(reply) = reply.take() {
                                let _ = reply.send(Ok(()));
                            }
                        },
                    )
                })
            });
            let (a, b) = match paired {
                Ok(PairApproval::BothApproved) => (Ok(()), Ok(())),
                Ok(PairApproval::Declined) => (
                    first.execute(|| owner.write_and_flush(access, offset, data)),
                    second.execute(|| owner.write_and_flush(peer_access, peer_at, peer_data)),
                ),
                Ok(PairApproval::FirstApproved { second_error }) => (Ok(()), Err(second_error)),
                Err(error) => {
                    let follower = shared_approval_error(&error);
                    (Err(error), Err(follower))
                }
            };
            drop(bytes);
            drop(second);
            (a, Some((peer, b)))
        } else {
            (
                first.execute(|| owner.write_and_flush(access, offset, data)),
                None,
            )
        };
        drop(bytes);
        drop(first);
        drop(credit);
        if let Some(checkpoint) = checkpoint
            && owner.background_checkpoint_due()
        {
            checkpoint.notify_one();
        }
        if let Some((peer, result)) = follower {
            let _ = peer.send(result);
        }
        if let Some(reply) = reply {
            let _ = reply.send(outcome);
        }
    }
}

#[cfg(test)]
mod tests;
