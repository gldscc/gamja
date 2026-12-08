//! In-RAM O(1) hashed timing wheel + overflow map for VisibilityTimeout, DelaySeconds, and Retention.

use std::collections::{BTreeMap, HashMap, VecDeque};

pub const WHEEL_SLOTS: usize = 1024;
pub const TICK_MS: u64 = 50;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerKind {
    DelayPromote,
    VisibilityExpire,
    CellRefill,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimerEntry {
    pub timer_id: u64,
    pub deadline_ms: u64,
    pub queue_pk: String,
    pub cell: u16,
    pub seq: u64,
    pub receipt_gen: u64,
    pub kind: TimerKind,
}

/// Hashed timing wheel (`1024 * 50ms = 51.2s` O(1) ring + overflow `BTreeMap` for long timeouts).
pub struct TimingWheel {
    base_tick: u64,
    slots: Vec<VecDeque<TimerEntry>>,
    overflow: BTreeMap<u64, Vec<TimerEntry>>,
    active_tokens: HashMap<u64, u64>,
    next_timer_id: u64,
}

impl TimingWheel {
    pub fn new(now_ms: u64) -> Self {
        Self {
            base_tick: now_ms / TICK_MS,
            slots: (0..WHEEL_SLOTS).map(|_| VecDeque::new()).collect(),
            overflow: BTreeMap::new(),
            active_tokens: HashMap::new(),
            next_timer_id: 1,
        }
    }

    /// Schedule a timer firing at `deadline_ms`, returning a `timer_id` token for O(1) cancellation.
    pub fn schedule(
        &mut self,
        deadline_ms: u64,
        queue_pk: String,
        cell: u16,
        seq: u64,
        receipt_gen: u64,
        kind: TimerKind,
    ) -> u64 {
        let timer_id = self.next_timer_id;
        self.next_timer_id = self.next_timer_id.wrapping_add(1).max(1);
        let entry = TimerEntry {
            timer_id,
            deadline_ms,
            queue_pk,
            cell,
            seq,
            receipt_gen,
            kind,
        };
        self.active_tokens.insert(timer_id, deadline_ms);
        let target_tick = deadline_ms.div_ceil(TICK_MS);
        let delta = target_tick.saturating_sub(self.base_tick);
        if (delta as usize) < WHEEL_SLOTS {
            let slot_idx = (target_tick as usize) % WHEEL_SLOTS;
            self.slots[slot_idx].push_back(entry);
        } else {
            self.overflow.entry(deadline_ms).or_default().push(entry);
        }
        timer_id
    }

    /// Cancel an active timer in O(1).
    pub fn cancel(&mut self, timer_id: u64) {
        self.active_tokens.remove(&timer_id);
    }

    /// Earliest pending deadline (`ms`), or `None` if empty.
    pub fn active_count(&self) -> usize {
        self.active_tokens.len()
    }

    pub fn next_deadline_ms(&self) -> Option<u64> {
        self.active_tokens.values().copied().min()
    }

    /// Advance the wheel up to `now_ms`, returning all non-cancelled due entries.
    pub fn advance(&mut self, now_ms: u64) -> Vec<TimerEntry> {
        let mut due = Vec::new();
        let target_tick = now_ms / TICK_MS;
        while self.base_tick <= target_tick {
            let slot_idx = (self.base_tick as usize) % WHEEL_SLOTS;
            let mut slot = std::mem::take(&mut self.slots[slot_idx]);
            let mut keep = VecDeque::new();
            while let Some(entry) = slot.pop_front() {
                if !self.active_tokens.contains_key(&entry.timer_id) {
                    continue;
                }
                if entry.deadline_ms <= now_ms {
                    self.active_tokens.remove(&entry.timer_id);
                    due.push(entry);
                } else {
                    keep.push_back(entry);
                }
            }
            self.slots[slot_idx] = keep;
            self.base_tick = self.base_tick.saturating_add(1);
        }

        // Promote overflow entries that now fit in the wheel or are already due.
        let horizon_ms = (self.base_tick + WHEEL_SLOTS as u64) * TICK_MS;
        let keys: Vec<u64> = self
            .overflow
            .range(..=horizon_ms)
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            if let Some(entries) = self.overflow.remove(&k) {
                for entry in entries {
                    if !self.active_tokens.contains_key(&entry.timer_id) {
                        continue;
                    }
                    if entry.deadline_ms <= now_ms {
                        self.active_tokens.remove(&entry.timer_id);
                        due.push(entry);
                    } else {
                        let tick = entry.deadline_ms.div_ceil(TICK_MS);
                        let slot_idx = (tick as usize) % WHEEL_SLOTS;
                        self.slots[slot_idx].push_back(entry);
                    }
                }
            }
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wheel_fires_short_and_long_timers_and_respects_cancellation() {
        let mut w = TimingWheel::new(1_000);
        let t_cancel = w.schedule(1_100, "q".into(), 0, 1, 1, TimerKind::VisibilityExpire);
        let _t_short = w.schedule(1_150, "q".into(), 0, 2, 1, TimerKind::DelayPromote);
        let _t_long = w.schedule(120_000, "q".into(), 1, 3, 1, TimerKind::VisibilityExpire);
        w.cancel(t_cancel);

        assert!(w.advance(1_050).is_empty());
        let fired1 = w.advance(1_200);
        assert_eq!(fired1.len(), 1);
        assert_eq!(fired1[0].seq, 2);

        let fired2 = w.advance(120_000);
        assert_eq!(fired2.len(), 1);
        assert_eq!(fired2[0].seq, 3);
        assert_eq!(w.next_deadline_ms(), None);
    }
}
