use super::{Class, Record};
use std::{
    collections::VecDeque,
    io::{self, Write},
    sync::{Condvar, Mutex, Once, OnceLock, TryLockError},
    thread,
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
    spare: Option<VecDeque<Record>>,
    queued: Option<Capture>,
    peaks: [Option<Record>; Class::ALL.len()],
    pending: bool,
    last_capture: Option<Instant>,
}

impl Tail {
    fn new() -> Self {
        Self {
            recent: VecDeque::with_capacity(RECORDS),
            spare: Some(VecDeque::with_capacity(RECORDS)),
            queued: None,
            peaks: Default::default(),
            pending: false,
            last_capture: None,
        }
    }

    fn push(&mut self, record: Record, threshold: u64, now: Instant) -> Option<Capture> {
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
        // While the output thread owns the other buffer, continue recording
        // recent requests and preserve evicted peaks in this buffer.
        let spare = self.spare.take()?;
        self.last_capture = Some(now);
        self.pending = false;
        let mut records = std::mem::replace(&mut self.recent, spare);
        records.extend(self.peaks.iter_mut().filter_map(Option::take));
        let trigger_id = records.iter().max_by_key(|item| item.total_us)?.id;
        Some(Capture {
            trigger_id,
            records,
        })
    }

    fn recycle(&mut self, mut capture: Capture) {
        capture.records.clear();
        self.spare = Some(capture.records);
    }
}

struct Capture {
    trigger_id: u64,
    records: VecDeque<Record>,
}

struct Recorder {
    state: Mutex<Tail>,
    ready: Condvar,
}

impl Recorder {
    fn new() -> Self {
        Self {
            state: Mutex::new(Tail::new()),
            ready: Condvar::new(),
        }
    }

    fn record(&self, record: Record, threshold: u64, now: Instant) -> bool {
        let mut state = match self.state.try_lock() {
            Ok(state) => state,
            Err(TryLockError::WouldBlock) => return false,
            Err(TryLockError::Poisoned(error)) => error.into_inner(),
        };
        if let Some(capture) = state.push(record, threshold, now) {
            state.queued = Some(capture);
            drop(state);
            self.ready.notify_one();
            return true;
        }
        false
    }

    fn write_one(&self, write: impl FnOnce(&Capture)) {
        let mut state = self.state.lock().unwrap_or_else(|error| error.into_inner());
        let capture = loop {
            if let Some(capture) = state.queued.take() {
                break capture;
            }
            state = self
                .ready
                .wait(state)
                .unwrap_or_else(|error| error.into_inner());
        };
        drop(state);
        write(&capture);
        self.state
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .recycle(capture);
    }
}

pub(super) fn record(record: Record, threshold: u64) {
    static RECORDER: OnceLock<Recorder> = OnceLock::new();
    static START: Once = Once::new();
    let recorder = RECORDER.get_or_init(Recorder::new);
    if recorder.record(record, threshold, Instant::now()) {
        START.call_once(|| {
            let _ = thread::Builder::new()
                .name("gamja-io-tail".into())
                .stack_size(128 * 1024)
                .spawn(move || {
                    loop {
                        recorder.write_one(emit);
                    }
                });
        });
    }
}

fn emit(capture: &Capture) {
    let stderr = io::stderr();
    let mut writer = io::BufWriter::new(stderr.lock());
    let _ = writeln!(
        writer,
        "io_request_tail pid={} trigger_id={} records={}",
        std::process::id(),
        capture.trigger_id,
        capture.records.len()
    );
    for item in &capture.records {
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
        let capture = tail.push(slow(200), 100, now).unwrap();
        assert_eq!(capture.trigger_id, 200);
        assert_eq!(capture.records.len(), RECENT);
        assert_eq!(
            capture.records.front().unwrap().id,
            (RECORDS - RECENT + 2) as u64
        );
        assert_eq!(capture.records.back().unwrap().id, 200);
        tail.recycle(capture);
        assert!(tail.push(slow(201), 100, now).is_none());
        let capture = tail.push(slow(202), 100, now + COOLDOWN).unwrap();
        assert_eq!(
            capture
                .records
                .iter()
                .map(|item| item.id)
                .collect::<Vec<_>>(),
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
        let capture = tail.push(slow(1, Class::Nfs, 100), 100, now).unwrap();
        tail.recycle(capture);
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
        let capture = tail.push(Record::default(), 100, now + COOLDOWN).unwrap();
        assert_eq!(capture.trigger_id, 4);
        assert_eq!(capture.records.len(), RECENT + 2);
        assert!(capture.records.iter().any(|record| record.id == 2));
        assert!(!capture.records.iter().any(|record| record.id == 3));
        tail.recycle(capture);
        assert!(
            tail.push(Record::default(), 100, now + COOLDOWN * 2)
                .is_none()
        );
    }

    #[test]
    fn a_blocked_capture_sink_cannot_stall_request_threads_or_allocate_another_batch() {
        use std::sync::mpsc;

        let recorder = Recorder::new();
        let slow = |id, total_us| Record {
            id,
            total_us,
            ..Record::default()
        };
        let now = Instant::now();
        recorder.record(slow(1, 200), 100, now);
        thread::scope(|scope| {
            let (entered, blocked) = mpsc::channel();
            let (release, resume) = mpsc::channel();
            let (completed, producer) = mpsc::channel();
            let recorder = &recorder;
            scope.spawn(move || {
                recorder.write_one(|capture| {
                    assert_eq!(capture.trigger_id, 1);
                    entered.send(()).unwrap();
                    resume.recv().unwrap();
                });
            });
            blocked.recv_timeout(Duration::from_secs(2)).unwrap();
            scope.spawn(move || {
                for id in 2..=200 {
                    recorder.record(slow(id, 1000 - id), 100, now + COOLDOWN);
                }
                let state = recorder.state.lock().unwrap();
                completed
                    .send((
                        state.recent.len(),
                        state.spare.is_none(),
                        state.queued.is_none(),
                    ))
                    .unwrap();
            });
            let bounded = producer.recv_timeout(Duration::from_secs(2));
            release.send(()).unwrap();
            assert_eq!(bounded.unwrap(), (RECENT, true, true));
        });
        recorder.record(Record::default(), 100, now + COOLDOWN);
        recorder.write_one(|capture| {
            assert_eq!(capture.trigger_id, 2);
            assert_eq!(capture.records.len(), RECENT + 1);
        });
    }
}
