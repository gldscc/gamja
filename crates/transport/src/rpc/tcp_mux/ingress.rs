//! Bounded per-stream ingress delivery, independent of the shared TCP reader.

use super::READER_BACKPRESSURE_TIMEOUT;
use crate::rpc::{
    frame::{CREDIT_UNIT_BYTES, DEFAULT_WINDOW_BYTES, FrameHeader, QosTier},
    protocol::FrameParts,
    qos::{CreditGate, CreditLease, QosScheduler},
};
use bytes::Bytes;
use contracts::upload::UploadControl;
use model::Result;
use std::sync::Arc;
use tokio::sync::{OwnedSemaphorePermit, mpsc, watch};

/// Bound queued frame metadata as well as payload bytes, across all streams.
/// Each pending frame holds one slot and its original receive-window lease.
pub(super) const MAX_PENDING_INGRESS_FRAMES: usize = DEFAULT_WINDOW_BYTES / CREDIT_UNIT_BYTES;

pub(super) struct IngressFrame {
    payload: Bytes,
    lease: CreditLease,
    slot: OwnedSemaphorePermit,
}

impl IngressFrame {
    pub(super) fn new(payload: Bytes, lease: CreditLease, slot: OwnedSemaphorePermit) -> Self {
        Self {
            payload,
            lease,
            slot,
        }
    }
}

/// Update connection credit after the pending queue and any in-flight frame
/// have been dropped, including on request cancellation or early completion.
struct IngressCredit {
    sched: Arc<QosScheduler<FrameParts>>,
    gate: Arc<CreditGate>,
}

impl IngressCredit {
    fn advertise(&self) {
        let _ = self.sched.push(
            QosTier::P0,
            FrameParts::empty(FrameHeader::credit(self.gate.window_units())),
        );
    }
}

impl Drop for IngressCredit {
    fn drop(&mut self) {
        self.advertise();
    }
}

pub(super) struct Ingress {
    // Keep the receiver before the credit guard: cancellation drops queued
    // leases before advertising the newly available receive window.
    pending: mpsc::Receiver<IngressFrame>,
    tx: mpsc::Sender<Result<Bytes>>,
    upload: watch::Receiver<Option<UploadControl>>,
    credit: IngressCredit,
}

impl Ingress {
    pub(super) fn new(
        tx: mpsc::Sender<Result<Bytes>>,
        upload: watch::Receiver<Option<UploadControl>>,
        sched: Arc<QosScheduler<FrameParts>>,
        gate: Arc<CreditGate>,
    ) -> (mpsc::Sender<IngressFrame>, Self) {
        let (sender, pending) = mpsc::channel(MAX_PENDING_INGRESS_FRAMES);
        (
            sender,
            Self {
                pending,
                tx,
                upload,
                credit: IngressCredit { sched, gate },
            },
        )
    }

    /// Forward frames in wire order; the request task owns this future, so a
    /// reset cancels both the delivery and the consumer without waiting on quota.
    /// Returns true only when a delivery timed out.
    pub(super) async fn forward(mut self) -> bool {
        while let Some(frame) = self.pending.recv().await {
            let IngressFrame {
                payload,
                lease,
                slot,
            } = frame;
            let delivered =
                deliver_server_stream_frame(&self.tx, payload, self.upload.clone()).await;
            drop(lease);
            drop(slot);
            match delivered {
                Ok(()) => self.credit.advertise(),
                Err(timed_out) => return timed_out,
            }
        }
        false
    }
}

pub(super) async fn deliver_server_stream_frame(
    tx: &mpsc::Sender<Result<Bytes>>,
    payload: Bytes,
    mut upload: watch::Receiver<Option<UploadControl>>,
) -> std::result::Result<(), bool> {
    match tx.try_send(Ok(payload)) {
        Ok(()) => Ok(()),
        Err(mpsc::error::TrySendError::Closed(_)) => Err(false),
        Err(mpsc::error::TrySendError::Full(item)) => {
            let send = tx.send(item);
            tokio::pin!(send);
            // Ordinary buffered reads retain their short isolation bound.
            // If streaming admission starts while the queue is already full,
            // switch the same pending send to the shared upload lifetime.
            let control = tokio::select! {
                biased;
                activated = upload.wait_for(Option::is_some) => {
                    match activated.ok().and_then(|value| value.clone()) {
                        Some(control) => control,
                        None => return Err(false),
                    }
                }
                result = tokio::time::timeout(READER_BACKPRESSURE_TIMEOUT, &mut send) => {
                    return match result {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(_)) => Err(false),
                        Err(_) => Err(true),
                    };
                }
            };
            match control.run(send).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(_)) => Err(false),
                Err(err) => Err(err.kind() == std::io::ErrorKind::TimedOut),
            }
        }
    }
}
