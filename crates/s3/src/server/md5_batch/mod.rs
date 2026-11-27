//! Bounded MD5 batching across independent upload streams.
mod lanes;

use std::{
    array::from_fn,
    collections::VecDeque,
    future::Future,
    io,
    sync::{
        Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use tokio::sync::oneshot;

const LANES: usize = 4;
pub(super) const WINDOW: usize = 64 * 1024;
const INITIAL_STATE: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

struct Input {
    state: [u32; 4],
    buffer: Vec<u8>,
    parallel_bytes: usize,
    _charge: Box<dyn Send>,
}

impl Input {
    fn scalar(&mut self) {
        md5::block_api::compress(&mut self.state, self.buffer.as_chunks::<64>().0);
    }
}

struct Waiting {
    ticket: u64,
    input: Input,
    reply: oneshot::Sender<Input>,
}

#[derive(Default)]
pub(super) struct Queue {
    active_bodies: AtomicUsize,
    next: AtomicU64,
    waiting: Mutex<VecDeque<Waiting>>,
}

pub(super) struct BodyActivity<'a>(&'a Queue);

impl BodyActivity<'_> {
    pub(super) fn has_peer(&self) -> bool {
        self.0.active_bodies.load(Ordering::Relaxed) > 1
    }
}

impl Drop for BodyActivity<'_> {
    fn drop(&mut self) {
        self.0.active_bodies.fetch_sub(1, Ordering::Relaxed);
    }
}

struct Registered<'a> {
    queue: &'a Queue,
    ticket: Option<u64>,
    reply: oneshot::Receiver<Input>,
}

impl Drop for Registered<'_> {
    fn drop(&mut self) {
        let Some(ticket) = self.ticket else { return };
        let canceled = {
            let mut waiting = self.queue.waiting.lock().unwrap_or_else(|e| e.into_inner());
            waiting
                .iter()
                .position(|job| job.ticket == ticket)
                .and_then(|index| waiting.remove(index))
        };
        drop(canceled);
    }
}

impl Registered<'_> {
    fn take_batch(&self, take_solo: bool) -> Option<[Option<Waiting>; LANES]> {
        let mut waiting = self.queue.waiting.lock().unwrap_or_else(|e| e.into_inner());
        if !take_solo
            && waiting.len() == 1
            && waiting
                .front()
                .is_some_and(|job| Some(job.ticket) == self.ticket)
        {
            return None;
        }
        Some(from_fn(|_| waiting.pop_front()))
    }

    async fn resolve(mut self) -> io::Result<Input> {
        let mut yielded = false;
        let result = loop {
            match self.reply.try_recv() {
                Ok(input) => break Ok(input),
                Err(oneshot::error::TryRecvError::Closed) => break Err(missing_digest()),
                Err(oneshot::error::TryRecvError::Empty) => {}
            };
            if let Some(jobs) = self.take_batch(yielded) {
                process(jobs);
                break (&mut self.reply).await.map_err(|_| missing_digest());
            }
            // A whole preparation pass has already run. Only a still-solo job
            // lets the runtime schedule another stream before hashing.
            let trace = model::io::trace::enabled()
                .then(crate::server::request_trace)
                .flatten();
            let _waiting = trace
                .as_ref()
                .map(|trace| trace.span(model::io::trace::Stage::PutHashYield));
            tokio::task::yield_now().await;
            yielded = true;
        };
        self.ticket = None;
        result
    }
}

impl Queue {
    pub(super) fn begin_body(&self) -> BodyActivity<'_> {
        self.active_bodies.fetch_add(1, Ordering::Relaxed);
        BodyActivity(self)
    }

    fn register(&self, input: Input) -> Result<Registered<'_>, Input> {
        let mut waiting = self.waiting.lock().unwrap_or_else(|e| e.into_inner());
        if waiting.len() == LANES {
            return Err(input);
        }
        let ticket = self.next.fetch_add(1, Ordering::Relaxed);
        let (reply, response) = oneshot::channel();
        waiting.push_back(Waiting {
            ticket,
            input,
            reply,
        });
        Ok(Registered {
            queue: self,
            ticket: Some(ticket),
            reply: response,
        })
    }
}

fn missing_digest() -> io::Error {
    io::Error::other("upload digest batch lost its result")
}

fn process(mut jobs: [Option<Waiting>; LANES]) {
    if jobs[1].is_none() {
        if let Some(mut job) = jobs[0].take() {
            job.input.scalar();
            let _ = job.reply.send(job.input);
        }
        return;
    }
    let mut state =
        from_fn(|word| from_fn(|lane| jobs[lane].as_ref().map_or(0, |job| job.input.state[word])));
    let zero = [0; 64];
    for index in 0..WINDOW / 64 {
        lanes::block(
            &mut state,
            from_fn(|lane| {
                jobs[lane]
                    .as_ref()
                    .map_or(&zero, |job| &job.input.buffer.as_chunks::<64>().0[index])
            }),
        );
    }
    for (lane, job) in jobs.into_iter().enumerate() {
        if let Some(mut job) = job {
            job.input.state = from_fn(|word| state[word][lane]);
            job.input.parallel_bytes += WINDOW;
            let _ = job.reply.send(job.input);
        }
    }
}

pub(super) struct Batched {
    input: Option<Input>,
    bytes: u64,
}

impl Batched {
    pub(super) fn new(charge: Box<dyn Send>) -> Self {
        Self {
            input: Some(Input {
                state: INITIAL_STATE,
                buffer: Vec::with_capacity(WINDOW),
                parallel_bytes: 0,
                _charge: charge,
            }),
            bytes: 0,
        }
    }

    pub(super) async fn update<T>(
        &mut self,
        mut bytes: &[u8],
        queue: &Queue,
        prepare: impl Future<Output = T>,
    ) -> io::Result<T> {
        self.bytes += bytes.len() as u64;
        let mut prepare = Some(prepare);
        let mut prepared = None;
        while !bytes.is_empty() {
            let input = self
                .input
                .as_mut()
                .ok_or_else(|| io::Error::other("MD5 batch input missing"))?;
            let amount = bytes.len().min(WINDOW - input.buffer.len());
            input.buffer.extend_from_slice(&bytes[..amount]);
            bytes = &bytes[amount..];
            if input.buffer.len() == WINDOW {
                let input = self
                    .input
                    .take()
                    .ok_or_else(|| io::Error::other("MD5 batch input missing"))?;
                let job = queue.register(input);
                let mut completed = match (job, prepare.take()) {
                    (Ok(job), Some(prepare)) => {
                        // Resolve the digest even when dispatch must wait for the
                        // preparation task. A ready dispatch still runs first.
                        let (value, resolved) = tokio::join!(prepare, job.resolve());
                        prepared = Some(value);
                        resolved?
                    }
                    (Ok(job), None) => job.resolve().await?,
                    (Err(mut input), prepare) => {
                        input.scalar();
                        if let Some(prepare) = prepare {
                            prepared = Some(prepare.await);
                        }
                        input
                    }
                };
                completed.buffer.clear();
                self.input = Some(completed);
            }
        }
        Ok(match prepare {
            Some(prepare) => prepare.await,
            None => prepared.ok_or_else(|| io::Error::other("MD5 batch preparation missing"))?,
        })
    }

    pub(super) fn finish(self) -> io::Result<([u8; 16], usize)> {
        let mut input = self
            .input
            .ok_or_else(|| io::Error::other("MD5 batch input missing"))?;
        let (full, tail) = input.buffer.as_chunks::<64>();
        md5::block_api::compress(&mut input.state, full);
        let mut pad = [[0; 64]; 2];
        pad[0][..tail.len()].copy_from_slice(tail);
        pad[0][tail.len()] = 128;
        let last = usize::from(tail.len() >= 56);
        pad[last][56..].copy_from_slice(&self.bytes.wrapping_mul(8).to_le_bytes());
        md5::block_api::compress(&mut input.state, &pad[..=last]);
        let mut result = [0; 16];
        for (out, word) in result.as_chunks_mut::<4>().0.iter_mut().zip(input.state) {
            *out = word.to_le_bytes();
        }
        Ok((result, input.parallel_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use md5::Digest;

    #[tokio::test]
    async fn md5_batch_tracks_peers_fragment_independence_parallel_lanes_and_cancellation()
    -> io::Result<()> {
        let queue = Queue::default();
        let first = queue.begin_body();
        assert!(!first.has_peer());
        {
            let second = queue.begin_body();
            assert!(first.has_peer() && second.has_peer());
        }
        assert!(!first.has_peer());
        drop(first);

        let bytes: Vec<_> = (0..(2 * WINDOW + 57))
            .map(|i| (i * 13 % 253) as u8)
            .collect();
        let expected: [u8; 16] = md5::Md5::digest(&bytes).into();
        for step in [1, 2023, WINDOW, WINDOW + 1, bytes.len()] {
            let mut calls = 0;
            let mut batched = Batched::new(Box::new(()));
            for fragment in bytes.chunks(step) {
                batched
                    .update(fragment, &queue, async { calls += 1 })
                    .await?;
            }
            assert_eq!(calls, bytes.len().div_ceil(step));
            assert_eq!(batched.finish()?.0, expected);
        }

        for count in [2, 4] {
            let bytes: Vec<_> = (0..count).map(|lane| vec![lane as u8; WINDOW]).collect();
            let jobs: Vec<_> = bytes
                .iter()
                .map(|bytes| {
                    queue
                        .register(Input {
                            state: INITIAL_STATE,
                            buffer: bytes.clone(),
                            parallel_bytes: 0,
                            _charge: Box::new(()),
                        })
                        .ok()
                        .unwrap()
                })
                .collect();
            for (job, bytes) in jobs.into_iter().zip(bytes) {
                let mut input = job.resolve().await?;
                assert_eq!(input.parallel_bytes, WINDOW);
                input.buffer.clear();
                let got = Batched {
                    input: Some(input),
                    bytes: WINDOW as u64,
                }
                .finish()?
                .0;
                let expected: [u8; 16] = md5::Md5::digest(bytes).into();
                assert_eq!(got, expected);
            }
        }
        let mut input = Batched::new(Box::new(())).input.unwrap();
        input.buffer.resize(WINDOW, 0);
        let registered = queue.register(input).ok().unwrap();
        assert_eq!(queue.waiting.lock().unwrap().len(), 1);
        drop(registered);
        assert!(queue.waiting.lock().unwrap().is_empty());
        Ok(())
    }
}
