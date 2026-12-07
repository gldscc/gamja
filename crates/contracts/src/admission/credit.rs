//! RAII credit lease handle released automatically on drop.

use super::Credits;
use model::{
    Result,
    io::{
        Class,
        trace::{Span, Stage, Trace},
    },
};
use std::sync::Arc;

pub struct Credit {
    owner: Arc<Credits>,
    class: Class,
    requests: usize,
    bytes: usize,
    trace: Option<Arc<Trace>>,
    held: Option<Span>,
}

impl Credit {
    pub(super) fn new(owner: Arc<Credits>, class: Class, requests: usize, bytes: usize) -> Self {
        Self {
            owner,
            class,
            requests,
            bytes,
            trace: None,
            held: None,
        }
    }

    pub fn observe(mut self, trace: Option<&Arc<Trace>>) -> Self {
        if self.requests != 0 {
            self.held = trace.map(|trace| trace.span(Stage::SlotHeld));
        }
        self.trace = trace.cloned();
        self
    }

    pub fn extend_bytes(&mut self, limit: usize) -> Result<()> {
        let extra = limit.saturating_sub(self.bytes);
        if extra != 0 {
            self.owner.take(self.class, 0, extra)?;
            self.bytes += extra;
        }
        Ok(())
    }
}

impl Drop for Credit {
    fn drop(&mut self) {
        if self.class == Class::Control {
            let slot = &self.owner.classes[Class::Control as usize].0;
            if self.requests != 0 {
                slot.requests
                    .fetch_sub(self.requests, std::sync::atomic::Ordering::Release);
            }
            if self.bytes != 0 {
                slot.bytes
                    .fetch_sub(self.bytes, std::sync::atomic::Ordering::Release);
            }
        } else {
            if self.requests != 0 {
                self.owner
                    .dim_requests(self.class)
                    .release_committed(self.requests);
            }
            if self.bytes != 0 {
                self.owner
                    .dim_bytes(self.class)
                    .release_committed(self.bytes);
            }
            if self.requests != 0 || self.bytes != 0 {
                self.owner.notify_waiters();
            }
        }
        drop(self.held.take());
        if let Some(trace) = &self.trace {
            if self.requests != 0 {
                trace.mark(Stage::SlotReleased);
            }
            if self.bytes != 0 {
                trace.mark(Stage::BytesReleased);
            }
        }
    }
}
