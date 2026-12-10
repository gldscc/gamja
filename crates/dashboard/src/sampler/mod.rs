use crate::{model::Sample, provider::Provider};
use ::model::{Error, Result};
use auth::http::console::{ConsoleAsset, ConsoleUi};
use parking_lot::Mutex;
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct Settings {
    pub interval: Duration,
    pub history_samples: usize,
}
impl Default for Settings {
    fn default() -> Self {
        Self {
            interval: Duration::from_secs(5),
            history_samples: 120,
        }
    }
}
struct Cache {
    bytes: Vec<u8>,
    history: crate::history::History,
    updated_at: Instant,
}
pub struct Dashboard {
    provider: Arc<dyn Provider>,
    settings: Settings,
    cache: Mutex<Cache>,
    stop: tokio::sync::watch::Sender<bool>,
    task: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    operation: tokio::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
    jobs: Arc<Mutex<crate::management::Jobs>>,
    closing: Arc<std::sync::atomic::AtomicBool>,
}
impl Dashboard {
    pub async fn new(provider: Arc<dyn Provider>, settings: Settings) -> Result<Arc<Self>> {
        if !(Duration::from_secs(1)..=Duration::from_secs(60)).contains(&settings.interval)
            || settings.history_samples == 0
            || settings.history_samples > 120
        {
            return Err(Error::InvalidArgument(
                "invalid dashboard sampling limits".into(),
            ));
        }
        let (stop, mut stopping) = tokio::sync::watch::channel(false);
        let this = Arc::new(Self {
            provider,
            settings: settings.clone(),
            cache: Mutex::new(Cache {
                bytes: Vec::new(),
                history: crate::history::History::new(settings.history_samples),
                updated_at: Instant::now(),
            }),
            stop,
            task: tokio::sync::Mutex::new(None),
            operation: tokio::sync::Mutex::new(None),
            jobs: Arc::new(Mutex::new(crate::management::Jobs::default())),
            closing: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });
        this.refresh().await?;
        let weak = Arc::downgrade(&this);
        let mut schedule = model::JitterSchedule::new_default(this.settings.interval);
        let task = tokio::spawn(async move {
            // First refresh ran synchronously above; desynchronize the periodic cadence.
            let mut wait = schedule.initial_phase();
            loop {
                tokio::select! {_ = tokio::time::sleep(wait)=>{},_ = stopping.changed()=>break}
                wait = schedule.next_interval();
                if *stopping.borrow() {
                    break;
                }
                let Some(this) = weak.upgrade() else {
                    break;
                };
                let _ = this.refresh().await;
            }
        });
        *this.task.lock().await = Some(task);
        Ok(this)
    }
    pub async fn stop_sampling(&self, timeout: Duration) -> Result<()> {
        let _ = self.stop.send(true);
        tokio::time::timeout(timeout, async {
            let mut slot = self.task.lock().await;
            if let Some(task) = slot.as_mut() {
                let result = task.await;
                slot.take();
                result.map_err(|_| {
                    Error::ResourceExhausted("dashboard sampler failed during drain".into())
                })?;
            }
            Ok(())
        })
        .await
        .map_err(|_| {
            Error::ResourceExhausted("dashboard sampler did not drain before deadline".into())
        })?
    }
    async fn refresh(&self) -> Result<()> {
        let provider = self.provider.clone();
        let mut snapshot = tokio::task::spawn_blocking(move || provider.snapshot())
            .await
            .map_err(|_| Error::ResourceExhausted("dashboard sampler failed".into()))??;
        let mut jobs: Vec<_> = self.jobs.lock().records.iter().cloned().collect();
        jobs.extend(snapshot.jobs);
        jobs.truncate(16);
        snapshot.jobs = jobs;
        snapshot.validate()?;
        let mut cache = self.cache.lock();
        if snapshot.history.is_empty() {
            cache.history.push(Sample {
                at_ms: snapshot.captured_at_ms,
                read_iops: snapshot.performance.read_iops,
                write_iops: snapshot.performance.write_iops,
                p99_ms: snapshot.performance.p99_ms,
                rss_bytes: snapshot.memory.rss_bytes,
                accounted_bytes: snapshot.memory.accounted_bytes,
            });
            snapshot.history = cache.history.series(0);
            snapshot.history_hour = cache.history.series(1);
            snapshot.history_six_hours = cache.history.series(2);
        }
        snapshot.validate()?;
        cache.bytes = serde_json::to_vec(&snapshot).map_err(Error::backend)?;
        cache.updated_at = Instant::now();
        Ok(())
    }
}
impl ConsoleUi for Dashboard {
    fn preview_placement(
        &self,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async move {
            let mut slot = self
                .operation
                .try_lock()
                .map_err(|_| Error::Conflict("management worker is busy".into()))?;
            if self.closing.load(std::sync::atomic::Ordering::Acquire) {
                return Err(Error::ResourceExhausted("console is draining".into()));
            }
            if slot.as_ref().is_some_and(|task| !task.is_finished()) {
                return Err(Error::Conflict("management worker is busy".into()));
            }
            let provider = self.provider.clone();
            let (send, receive) = tokio::sync::oneshot::channel();
            *slot = Some(tokio::task::spawn_blocking(move || {
                let _ = send.send(provider.preview_placement(&bytes));
            }));
            drop(slot);
            receive
                .await
                .map_err(|_| Error::ResourceExhausted("placement preview stopped".into()))?
        })
    }

    fn command(
        &self,
        bytes: Vec<u8>,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async move {
            use std::sync::atomic::Ordering;
            let request: crate::management::Request = serde_json::from_slice(&bytes)
                .map_err(|_| Error::InvalidArgument("invalid management command".into()))?;
            let mut slot = self.operation.lock().await;
            if self.closing.load(Ordering::Acquire) {
                return Err(Error::ResourceExhausted("console is draining".into()));
            }
            if slot.as_ref().is_some_and(|task| !task.is_finished()) {
                return Err(Error::Conflict("management worker is busy".into()));
            }
            if let Some(task) = slot.take() {
                task.await
                    .map_err(|_| Error::ResourceExhausted("management worker failed".into()))?;
            }
            {
                let cache = self.cache.lock();
                let snapshot: crate::model::Snapshot =
                    serde_json::from_slice(&cache.bytes).map_err(|_| Error::NotFound)?;
                if !snapshot
                    .management
                    .iter()
                    .any(|c| c == request.command.name())
                {
                    return Err(Error::NotFound);
                }
                if request.command.name() != "analyze" && request.confirmation != snapshot.volume.id
                {
                    return Err(Error::InvalidArgument(
                        "volume confirmation does not match".into(),
                    ));
                }
            }
            let job = self.jobs.lock().start(request.command.name())?;
            let shutdown = matches!(
                request.command,
                crate::management::Command::Drain
                    | crate::management::Command::Handoff
                    | crate::management::Command::Restart
                    | crate::management::Command::Replace { .. }
                    | crate::management::Command::Remove { .. }
            );
            let provider = self.provider.clone();
            let jobs = self.jobs.clone();
            let id = job.id;
            let cancelled = self.closing.clone();
            *slot = Some(tokio::task::spawn_blocking(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    provider.execute(request.command, &cancelled)
                }))
                .unwrap_or_else(|_| {
                    Err(Error::OutcomeUnknown(
                        "management worker panicked; verify storage state".into(),
                    ))
                });
                jobs.lock().finish(id, result);
            }));
            if shutdown {
                if let Some(task) = slot.as_mut() {
                    task.await
                        .map_err(|_| Error::OutcomeUnknown("lifecycle request failed".into()))?;
                }
                slot.take();
                let current = self
                    .jobs
                    .lock()
                    .records
                    .front()
                    .cloned()
                    .ok_or(Error::NotFound)?;
                return serde_json::to_vec(&current).map_err(Error::backend);
            }
            serde_json::to_vec(&job).map_err(Error::backend)
        })
    }
    fn quiesce(&self, timeout: Duration) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>> {
        Box::pin(async move {
            self.closing
                .store(true, std::sync::atomic::Ordering::Release);
            tokio::time::timeout(timeout, async {
                let mut operation = self.operation.lock().await;
                if let Some(task) = operation.as_mut() {
                    task.await.map_err(|_| {
                        Error::OutcomeUnknown("management task failed during drain".into())
                    })?;
                }
                operation.take();
                self.stop_sampling(timeout).await
            })
            .await
            .map_err(|_| Error::ResourceExhausted("management work did not drain".into()))?
        })
    }
    fn asset(&self, path: &str) -> Option<ConsoleAsset> {
        crate::assets::get_admin_asset(path)
    }
    fn snapshot(&self) -> Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async move {
            let cache = self.cache.lock();
            if cache.updated_at.elapsed() > self.settings.interval * 3 {
                return Err(Error::ResourceExhausted(
                    "dashboard telemetry is stale".into(),
                ));
            }
            Ok(cache.bytes.clone())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Condvar;
    use std::sync::atomic::{AtomicBool, Ordering};
    struct Blocking {
        gate: Arc<(Mutex<bool>, Condvar)>,
        started: Arc<AtomicBool>,
    }
    impl Provider for Blocking {
        fn snapshot(&self) -> Result<crate::model::Snapshot> {
            let mut s: crate::model::Snapshot =
                serde_json::from_str(include_str!("../../examples/fixtures/overview.json"))
                    .unwrap();
            s.management = vec!["analyze".into()];
            Ok(s)
        }
        fn execute(
            &self,
            _: crate::management::Command,
            _: &AtomicBool,
        ) -> Result<crate::management::Outcome> {
            self.started.store(true, Ordering::Release);
            let (lock, changed) = &*self.gate;
            let mut done = lock.lock();
            while !*done {
                changed.wait(&mut done);
            }
            Ok(crate::management::Outcome::default())
        }
    }
    struct ManagementFixture(Mutex<crate::model::Snapshot>);

    impl Provider for ManagementFixture {
        fn snapshot(&self) -> Result<crate::model::Snapshot> {
            Ok(self.0.lock().clone())
        }
    }

    #[tokio::test]
    async fn management_result_byte_bound_preserves_snapshot_refresh() {
        use crate::management::Outcome;
        use crate::model::Snapshot;

        let provider = Arc::new(ManagementFixture(Mutex::new(
            serde_json::from_str(include_str!("../../examples/fixtures/overview.json")).unwrap(),
        )));
        let dashboard = Dashboard::new(
            provider.clone(),
            Settings {
                interval: Duration::from_secs(60),
                ..Settings::default()
            },
        )
        .await
        .unwrap();
        // Drive refresh directly, without racing the periodic sampler.
        dashboard
            .stop_sampling(Duration::from_secs(2))
            .await
            .unwrap();

        let cases = [
            (Ok(("界".repeat(400), false)), "界".repeat(341), "complete"),
            (Ok(("🚀".repeat(300), true)), "🚀".repeat(256), "submitted"),
            (
                Ok((format!("a{}", "🚀".repeat(300)), false)),
                format!("a{}", "🚀".repeat(255)),
                "complete",
            ),
            (
                Ok((format!("{}a界", "界".repeat(341)), false)),
                format!("{}a", "界".repeat(341)),
                "complete",
            ),
            (Ok(("a".repeat(1023), false)), "a".repeat(1023), "complete"),
            (Ok(("a".repeat(1024), false)), "a".repeat(1024), "complete"),
            (Ok(("a".repeat(1025), false)), "a".repeat(1024), "complete"),
            (
                Err("界".repeat(400)),
                format!("invalid argument: {}", "界".repeat(335)),
                "failed",
            ),
        ];

        for (input, expected, state) in cases {
            let result = input
                .map(|(detail, submitted)| Outcome {
                    detail,
                    submitted,
                    ..Outcome::default()
                })
                .map_err(|detail| Error::InvalidArgument(detail.into()));
            let raw_detail = match &result {
                Ok(outcome) => outcome.detail.clone(),
                Err(error) => error.to_string(),
            };
            let job_id = {
                let mut jobs = dashboard.jobs.lock();
                let job = jobs.start("analyze").unwrap();
                jobs.finish(job.id, result);
                job.id
            };

            dashboard.cache.lock().updated_at = Instant::now() - Duration::from_secs(181);
            assert!(ConsoleUi::snapshot(dashboard.as_ref()).await.is_err());
            dashboard.refresh().await.unwrap();
            let bytes = ConsoleUi::snapshot(dashboard.as_ref()).await.unwrap();
            let snapshot: Snapshot = serde_json::from_slice(&bytes).unwrap();
            snapshot.validate().unwrap();
            assert_eq!(snapshot.jobs[0].id, job_id);
            assert_eq!(snapshot.jobs[0].state, state);
            assert_eq!(snapshot.jobs[0].detail, expected);

            // An untruncated provider job is genuinely invalid, not repaired by
            // validation or sampling. It must leave the last good cache intact.
            if raw_detail.len() > 1024 {
                let original_detail = {
                    let mut snapshot = provider.0.lock();
                    let original = std::mem::replace(&mut snapshot.jobs[0].detail, raw_detail);
                    assert!(matches!(
                        snapshot.validate(),
                        Err(Error::InvalidArgument(message))
                            if message == "dashboard text exceeds field bounds"
                    ));
                    original
                };
                let updated_at = dashboard.cache.lock().updated_at;
                assert!(matches!(
                    dashboard.refresh().await,
                    Err(Error::InvalidArgument(message))
                        if message == "dashboard text exceeds field bounds"
                ));
                {
                    let cache = dashboard.cache.lock();
                    assert_eq!(cache.bytes, bytes);
                    assert_eq!(cache.updated_at, updated_at);
                }
                provider.0.lock().jobs[0].detail = original_detail;
            }
        }
    }

    #[tokio::test]
    async fn stale_samples_fail_and_drain_timeout_keeps_actual_worker() {
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let started = Arc::new(AtomicBool::new(false));
        let dashboard = Dashboard::new(
            Arc::new(Blocking {
                gate: gate.clone(),
                started: started.clone(),
            }),
            Settings {
                interval: Duration::from_secs(60),
                history_samples: 120,
            },
        )
        .await
        .unwrap();
        dashboard.cache.lock().updated_at = Instant::now() - Duration::from_secs(181);
        assert!(ConsoleUi::snapshot(dashboard.as_ref()).await.is_err());

        ConsoleUi::command(
            dashboard.as_ref(),
            br#"{"confirmation":"","command":{"operation":"analyze"}}"#.to_vec(),
        )
        .await
        .unwrap();
        let result = ConsoleUi::quiesce(dashboard.as_ref(), Duration::from_millis(30)).await;
        let did_start = started.load(Ordering::Acquire);
        *gate.0.lock() = true;
        gate.1.notify_all();
        assert!(result.is_err());
        assert!(did_start);
        ConsoleUi::quiesce(dashboard.as_ref(), Duration::from_secs(2))
            .await
            .unwrap();
    }
}
