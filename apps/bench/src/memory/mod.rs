//! RSS measurements include this benchmark's verifier, capped samples and sampler overhead.
#[cfg(target_os = "macos")]
use model::MutexExt;
use serde::Serialize;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

#[cfg(target_os = "macos")]
static SAMPLE_PROCESS: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// A sampling child must exit before closing/reopening an exclusively locked local image.
pub fn without_sampling<T>(operation: impl FnOnce() -> T) -> T {
    #[cfg(target_os = "macos")]
    let _sampling = SAMPLE_PROCESS.lock_or_recover();
    operation()
}

#[cfg(target_os = "linux")]
fn proc_value(field: &str) -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with(field))?;
    let mut words = line.split_whitespace();
    words.next()?;
    let value = words.next()?.parse::<u64>().ok()?;
    if words.next()? != "kB" {
        return None;
    }
    value.checked_mul(1024)
}

pub fn current() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        proc_value("VmRSS:")
    }
    #[cfg(target_os = "macos")]
    {
        let _sampling = SAMPLE_PROCESS.lock_or_recover();
        let output = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        String::from_utf8(output.stdout)
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()?
            .checked_mul(1024)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}
pub fn os_peak() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        proc_value("VmHWM:")
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}
pub fn method() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "/proc/self/status VmRSS and VmHWM, kernel kB converted with 1024"
    }
    #[cfg(target_os = "macos")]
    {
        "ps -o rss= -p PID, KiB converted with 1024; no OS peak provided"
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        "RSS unavailable on this platform"
    }
}

pub struct Sampler {
    stop: Arc<AtomicBool>,
    peak: Arc<AtomicU64>,
    samples: Arc<AtomicU64>,
    thread: Option<JoinHandle<()>>,
    interval: u64,
}
#[derive(Debug, Serialize)]
pub struct Sampling {
    pub method: &'static str,
    pub interval_ms: u64,
    pub samples: u64,
    pub observed_peak_rss_bytes: Option<u64>,
    pub os_peak_rss_bytes: Option<u64>,
}
impl Sampler {
    pub fn start(interval: u64) -> std::io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let peak = Arc::new(AtomicU64::new(0));
        let samples = Arc::new(AtomicU64::new(0));
        let (s, p, n) = (stop.clone(), peak.clone(), samples.clone());
        let thread = thread::Builder::new()
            .name("bench-rss".into())
            .stack_size(256 * 1024)
            .spawn(move || {
                while !s.load(Ordering::Acquire) {
                    if let Some(bytes) = current() {
                        p.fetch_max(bytes, Ordering::Relaxed);
                        n.fetch_add(1, Ordering::Relaxed);
                    }
                    // Dedicated OS-thread RSS sampler sleep interval.
                    #[allow(clippy::disallowed_methods)]
                    thread::sleep(Duration::from_millis(interval));
                }
            })?;
        Ok(Self {
            stop,
            peak,
            samples,
            thread: Some(thread),
            interval,
        })
    }
    pub fn observe(&self, bytes: Option<u64>) {
        if let Some(bytes) = bytes {
            self.peak.fetch_max(bytes, Ordering::Relaxed);
            self.samples.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn finish(mut self) -> Sampling {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let samples = self.samples.load(Ordering::Relaxed);
        Sampling {
            method: method(),
            interval_ms: self.interval,
            samples,
            observed_peak_rss_bytes: if samples == 0 {
                None
            } else {
                Some(self.peak.load(Ordering::Relaxed))
            },
            os_peak_rss_bytes: os_peak(),
        }
    }
}
impl Drop for Sampler {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
