use super::{Class, Record};
use std::{
    collections::VecDeque,
    io::{self, Write},
    sync::{Mutex, OnceLock, TryLockError},
    time::{Duration, Instant},
};

const RECORDS: usize = 128;
const RECENT: usize = RECORDS - Class::ALL.len();
const COOLDOWN: Duration = Duration::from_secs(1);

pub(super) fn threshold_us() -> Option<u64> {
    std::env::var("GAMJA_IO_REQUEST_TAIL_US")
        .ok()?
        .parse()
        .ok()
        .filter(|minimum| *minimum > 0)
}

struct Tail {
    recent: VecDeque<Record>,
    peaks: [Option<Record>; Class::ALL.len()],
    pending: bool,
    last_capture: Option<Instant>,
}

impl Tail {
    fn new() -> Self {
        Self {
            recent: VecDeque::with_capacity(RECORDS),
            peaks: Default::default(),
            pending: false,
            last_capture: None,
        }
    }

    fn push(
        &mut self,
        record: Record,
        threshold: u64,
        now: Instant,
    ) -> Option<(u64, VecDeque<Record>)> {
        if self.recent.len() == RECENT
            && let Some(evicted) = self.recent.pop_front()
            && evicted.total_us >= threshold
        {
            let peak = &mut self.peaks[evicted.class as usize];
            if peak
                .as_ref()
                .is_none_or(|prior| evicted.total_us > prior.total_us)
            {
                *peak = Some(evicted);
            }
        }
        self.pending |= record.total_us >= threshold;
        self.recent.push_back(record);
        if !self.pending || self.last_capture.is_some_and(|last| now - last < COOLDOWN) {
            return None;
        }
        self.last_capture = Some(now);
        self.pending = false;
        let mut capture = std::mem::replace(&mut self.recent, VecDeque::with_capacity(RECORDS));
        capture.extend(self.peaks.iter_mut().filter_map(Option::take));
        let trigger_id = capture.iter().max_by_key(|item| item.total_us)?.id;
        Some((trigger_id, capture))
    }
}

pub(super) fn record(record: Record, threshold: u64) {
    static TAIL: OnceLock<Mutex<Tail>> = OnceLock::new();
    let tail = TAIL.get_or_init(|| Mutex::new(Tail::new()));
    let mut tail = match tail.try_lock() {
        Ok(tail) => tail,
        Err(TryLockError::WouldBlock) => return,
        Err(TryLockError::Poisoned(error)) => error.into_inner(),
    };
    let Some((trigger_id, capture)) = tail.push(record, threshold, Instant::now()) else {
        return;
    };
    drop(tail);

    let stderr = io::stderr();
    let mut writer = io::BufWriter::new(stderr.lock());
    let _ = writeln!(
        writer,
        "io_request_tail pid={} trigger_id={} records={}",
        std::process::id(),
        trigger_id,
        capture.len()
    );
    for item in capture {
        let _ = writeln!(writer, "{item}");
    }
    let _ = writer.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_the_latest_records_and_limits_capture_rate() {
        let mut tail = Tail::new();
        let now = Instant::now();
        for id in 0..=RECORDS as u64 {
            assert!(
                tail.push(
                    Record {
                        id,
                        ..Record::default()
                    },
                    100,
                    now
                )
                .is_none()
            );
        }
        let slow = |id| Record {
            id,
            total_us: 100,
            ..Record::default()
        };
        let (trigger, captured) = tail.push(slow(200), 100, now).unwrap();
        assert_eq!(trigger, 200);
        assert_eq!(captured.len(), RECENT);
        assert_eq!(captured.front().unwrap().id, (RECORDS - RECENT + 2) as u64);
        assert_eq!(captured.back().unwrap().id, 200);
        assert!(tail.push(slow(201), 100, now).is_none());
        let (_, captured) = tail.push(slow(202), 100, now + COOLDOWN).unwrap();
        assert_eq!(
            captured.iter().map(|item| item.id).collect::<Vec<_>>(),
            [201, 202]
        );
    }

    #[test]
    fn retains_each_classes_slowest_evicted_request_until_the_next_capture() {
        let mut tail = Tail::new();
        let now = Instant::now();
        let slow = |id, class, total_us| Record {
            id,
            class,
            total_us,
            ..Record::default()
        };
        assert!(tail.push(slow(1, Class::Nfs, 100), 100, now).is_some());
        assert!(tail.push(slow(2, Class::S3, 740), 100, now).is_none());
        assert!(tail.push(slow(3, Class::S3, 280), 100, now).is_none());
        assert!(tail.push(slow(4, Class::Nfs, 900), 100, now).is_none());
        for id in 5..=RECORDS as u64 + 5 {
            assert!(
                tail.push(
                    Record {
                        id,
                        ..Record::default()
                    },
                    100,
                    now
                )
                .is_none()
            );
        }
        let (trigger, capture) = tail.push(Record::default(), 100, now + COOLDOWN).unwrap();
        assert_eq!(trigger, 4);
        assert_eq!(capture.len(), RECENT + 2);
        assert!(capture.iter().any(|record| record.id == 2));
        assert!(!capture.iter().any(|record| record.id == 3));
        assert!(
            tail.push(Record::default(), 100, now + COOLDOWN * 2)
                .is_none()
        );
    }
}
