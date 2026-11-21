//! Commit admission without changing the Store's single durable writer.
use super::{Store, fenced, lock_error};
use crate::{Error, Result, budget};
use model::io::Class;
use std::{collections::LinkedList, mem::size_of, time::Duration};

const CLASSES: usize = Class::ALL.len();
const BACKGROUND: usize = Class::Background as usize;

/// A class's writer admissions and total time spent in the queued portion of admission.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CommitClassStats {
    pub queued: u64,
    pub started: u64,
    pub denied: u64,
    pub wait_ns: u64,
    pub max_wait_ns: u64,
    pub waiting: usize,
    pub peak_waiting: usize,
}

/// Stats are cumulative for the lifetime of a Store. Classes are ordered
/// Block, S3, Nfs, Background, Control, Other.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CommitQueueStats {
    pub enabled: bool,
    pub waiting: usize,
    pub peak_waiting: usize,
    pub classes: [CommitClassStats; CLASSES],
}

#[derive(Default)]
struct Lane {
    // Nodes are covered by the existing per-waiter lease and freed on dequeue.
    tickets: LinkedList<u64>,
    stats: CommitClassStats,
}

pub(super) struct CommitQueue {
    lanes: [Lane; CLASSES],
    next_ticket: u64,
    next_lane: usize,
    peak_waiting: usize,
    foreground_quota: u16,
    foreground_since_background: u16,
    _memory: budget::MemoryLease,
}

#[derive(Clone, Copy)]
pub(super) struct Ticket {
    lane: usize,
    id: u64,
}

impl CommitQueue {
    pub(super) fn new(memory: budget::MemoryLease, foreground_quota: u16) -> Self {
        Self {
            lanes: Default::default(),
            next_ticket: 0,
            next_lane: 0,
            peak_waiting: 0,
            foreground_quota,
            foreground_since_background: 0,
            _memory: memory,
        }
    }

    pub fn push(
        &mut self,
        class: Class,
        waiting: usize,
        limit: usize,
        exhausted: &'static str,
    ) -> Result<Ticket> {
        let selected = class as usize;
        // A full-sized queue leaves one descriptor available to each absent class.
        let reserved = if limit >= CLASSES {
            self.lanes
                .iter()
                .enumerate()
                .filter(|(i, lane)| *i != selected && lane.tickets.is_empty())
                .count()
        } else {
            0
        };
        if waiting >= limit.saturating_sub(reserved) {
            self.deny(class);
            return Err(Error::ResourceExhausted(exhausted.into()));
        }
        self.next_ticket = self
            .next_ticket
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("writer admission ticket exhausted".into()))?;
        let queue = &mut self.lanes[selected];
        queue.tickets.push_back(self.next_ticket);
        queue.stats.queued = queue.stats.queued.saturating_add(1);
        queue.stats.peak_waiting = queue.stats.peak_waiting.max(queue.tickets.len());
        self.peak_waiting = self.peak_waiting.max(waiting + 1);
        Ok(Ticket {
            lane: selected,
            id: self.next_ticket,
        })
    }

    pub fn is_next(&self, ticket: Ticket) -> bool {
        let background = self.lanes[BACKGROUND].tickets.front();
        if self.foreground_quota != 0
            && self.foreground_since_background >= self.foreground_quota
            && let Some(id) = background
        {
            return ticket.lane == BACKGROUND && ticket.id == *id;
        }
        for offset in 0..CLASSES {
            let index = (self.next_lane + offset) % CLASSES;
            if self.foreground_quota != 0 && index == BACKGROUND {
                continue;
            }
            if let Some(id) = self.lanes[index].tickets.front() {
                return index == ticket.lane && *id == ticket.id;
            }
        }
        ticket.lane == BACKGROUND && background == Some(&ticket.id)
    }

    pub fn start(&mut self, class: Class) {
        self.start_lane(class as usize);
    }

    fn start_lane(&mut self, lane: usize) {
        let stats = &mut self.lanes[lane].stats;
        stats.started = stats.started.saturating_add(1);
        if self.foreground_quota != 0 {
            if lane == BACKGROUND {
                self.foreground_since_background = 0;
                return;
            }
            // Keep grants earned across short-lived background tickets.
            self.foreground_since_background = self
                .foreground_since_background
                .saturating_add(1)
                .min(self.foreground_quota);
        }
        self.next_lane = (lane + 1) % CLASSES;
    }

    pub fn deny(&mut self, class: Class) {
        let stats = &mut self.lanes[class as usize].stats;
        stats.denied = stats.denied.saturating_add(1);
    }

    pub fn finish(&mut self, ticket: Ticket, waited: Duration, accepted: bool) {
        let queue = &mut self.lanes[ticket.lane];
        if accepted {
            assert_eq!(
                queue.tickets.pop_front(),
                Some(ticket.id),
                "wrong writer ticket"
            );
        } else {
            assert_eq!(
                queue.tickets.extract_if(|id| *id == ticket.id).next(),
                Some(ticket.id),
                "missing canceled writer ticket"
            );
            queue.stats.denied = queue.stats.denied.saturating_add(1);
        }
        let ns = u64::try_from(waited.as_nanos()).unwrap_or(u64::MAX);
        queue.stats.wait_ns = queue.stats.wait_ns.saturating_add(ns);
        queue.stats.max_wait_ns = queue.stats.max_wait_ns.max(ns);
        if accepted {
            self.start_lane(ticket.lane);
        }
    }

    pub(super) fn snapshot(&self, waiting: usize) -> CommitQueueStats {
        CommitQueueStats {
            enabled: true,
            waiting,
            peak_waiting: self.peak_waiting,
            classes: std::array::from_fn(|i| {
                let lane = &self.lanes[i];
                CommitClassStats {
                    waiting: lane.tickets.len(),
                    ..lane.stats
                }
            }),
        }
    }
}

impl Store {
    /// Enable fair writer admission before accepting traffic. The queue uses the Store's
    /// existing waiter count, descriptor allowance and single durable writer.
    pub fn enable_commit_queue(&self) -> Result<()> {
        self.enable_commit_queue_with_foreground_quota(0)
    }

    /// Grants between background writers when both types have queued work.
    /// Zero selects class round-robin. Idle writer capacity can serve either type.
    pub fn enable_commit_queue_with_foreground_quota(&self, foreground_quota: u16) -> Result<()> {
        let mut admission = self.inner.admission.lock().map_err(|_| lock_error())?;
        if self.is_fenced() {
            return Err(fenced());
        }
        if admission.draining {
            return Err(Error::ResourceExhausted("raw store is draining".into()));
        }
        if let Some(queue) = &admission.queue {
            return if queue.foreground_quota == foreground_quota {
                Ok(())
            } else {
                Err(Error::Conflict(
                    "writer admission policy already enabled".into(),
                ))
            };
        }
        if admission.writers != 0 || admission.waiters != 0 {
            return Err(Error::Conflict("writer admission is in use".into()));
        }
        let memory = self
            .inner
            .budget
            .reserve(size_of::<CommitQueue>(), budget::Class::General)?;
        admission.queue = Some(Box::new(CommitQueue::new(memory, foreground_quota)));
        Ok(())
    }

    pub fn commit_queue_stats(&self) -> CommitQueueStats {
        let admission = self
            .inner
            .admission
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        match &admission.queue {
            Some(queue) => queue.snapshot(admission.waiters),
            None => CommitQueueStats {
                waiting: admission.waiters,
                ..CommitQueueStats::default()
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn foreground_quota_survives_background_retry_and_never_idles_the_writer() -> Result<()> {
        let budget = budget::Budget::new(crate::Limits::default())?;
        let memory = budget.reserve(size_of::<CommitQueue>(), budget::Class::General)?;
        let mut queue = CommitQueue::new(memory, 2);
        let expired = queue.push(Class::Background, 0, 16, "full")?;
        let s3 = queue.push(Class::S3, 1, 16, "full")?;
        let nfs = queue.push(Class::Nfs, 2, 16, "full")?;
        assert!(!queue.is_next(expired));
        assert!(queue.is_next(s3));
        queue.finish(s3, Duration::ZERO, true);
        queue.finish(expired, Duration::from_millis(5), false);
        assert!(queue.is_next(nfs));
        queue.finish(nfs, Duration::ZERO, true);

        let retry = queue.push(Class::Background, 0, 16, "full")?;
        let nfs = queue.push(Class::Nfs, 1, 16, "full")?;
        assert!(queue.is_next(retry));
        queue.finish(retry, Duration::ZERO, true);
        let idle = queue.push(Class::Background, 1, 16, "full")?;
        assert!(!queue.is_next(idle));
        assert!(queue.is_next(nfs));
        queue.finish(nfs, Duration::ZERO, true);
        assert!(queue.is_next(idle));
        Ok(())
    }
}
