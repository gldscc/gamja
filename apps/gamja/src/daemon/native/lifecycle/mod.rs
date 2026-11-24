//! Incremental maintenance; stop waits actual blocking work rather than aborting its future.

mod approval;
mod replication;
pub(crate) use approval::ApprovalWorkers;
pub(crate) use replication::ReplicationHandle;

use contracts::containers::{Directory, Kind};
use model::{Error, Result};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{sync::watch, task::JoinHandle};
pub(crate) struct Maintenance {
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
    closed: Arc<AtomicBool>,
}
impl Maintenance {
    pub fn start(
        authority: Arc<auth::Authority>,
        files: Option<Arc<pool::Files>>,
        catalog: Arc<super::catalog::Catalog>,
        uploads: Option<s3::multipart::web::Uploads>,
        grace: Duration,
    ) -> Self {
        let (stop, mut stopping) = watch::channel(false);
        let closed = Arc::new(AtomicBool::new(false));
        let closing = closed.clone();
        let task = tokio::spawn(async move {
            let ready = Instant::now() + grace + Duration::from_secs(1);
            let (mut flow, mut sessions, mut credentials, mut orphans) = (None, None, None, None);
            let mut dav_credentials = None;
            let mut tick = 0u64;
            let mut managed_cursors = std::collections::BTreeMap::new();
            let mut managed_index = 0usize;
            loop {
                tokio::select! {_ = stopping.changed()=>break,_ = tokio::time::sleep(Duration::from_secs(1))=>{}}
                if *stopping.borrow() {
                    break;
                }
                tick = tick.wrapping_add(1);
                if let Some(uploads) = &uploads
                    && let Err(error) = uploads.kick().await
                {
                    eprintln!(
                        "Web completion maintenance failed: {}",
                        error.code().as_str()
                    );
                }
                if tick.is_multiple_of(60)
                    && let Some(uploads) = &uploads
                    && let Err(error) = uploads.cleanup().await
                {
                    eprintln!("Web upload maintenance failed: {}", error.code().as_str());
                }
                let retiring = catalog.clone();
                match tokio::task::spawn_blocking(move || retiring.retire_step())
                    .await
                    .map_err(|_| {
                        Error::ResourceExhausted("filesystem retirement worker failed".into())
                    })? {
                    Ok(()) | Err(Error::Conflict(_) | Error::ResourceExhausted(_)) => {}
                    Err(e) => return Err(e),
                }
                let shares = catalog.containers(Kind::Share)?;
                managed_cursors.retain(|slot, _| shares.iter().any(|c| c.slot == *slot));
                let managed = shares
                    .into_iter()
                    .filter(|c| c.slot != 0)
                    .collect::<Vec<_>>();
                if !managed.is_empty() {
                    let c = managed[managed_index % managed.len()].clone();
                    managed_index = managed_index.wrapping_add(1);
                    let lease = match catalog.enter(model::DatasetId(c.dataset)) {
                        Ok(lease) => lease,
                        Err(Error::NotFound | Error::Conflict(_)) => continue,
                        Err(e) => return Err(e),
                    };
                    let fs = catalog.filesystem(&c)?;
                    let cursor = managed_cursors.get(&c.slot).copied().flatten();
                    let reap = Instant::now() >= ready;
                    let closing = closing.clone();
                    let next = tokio::task::spawn_blocking(move || {
                        let _lease = lease;
                        fs.reconcile()?;
                        if reap && !closing.load(Ordering::Acquire) {
                            fs.resume_reclamation();
                            fs.reap_orphans(cursor, 32)
                        } else {
                            Ok(cursor)
                        }
                    })
                    .await
                    .map_err(|_| {
                        Error::ResourceExhausted("filesystem maintenance worker failed".into())
                    })?;
                    match next {
                        Ok(next) => {
                            managed_cursors.insert(c.slot, next);
                        }
                        Err(
                            filesystem::model::Error::Resource
                            | filesystem::model::Error::Conflict
                            | filesystem::model::Error::Storage(Error::ResourceExhausted(_)),
                        ) => {}
                        Err(e) => return Err(Error::Backend(Box::new(e))),
                    }
                }
                for (name, cursor) in [
                    ("flow", &mut flow),
                    ("session", &mut sessions),
                    ("credential", &mut credentials),
                    ("davcredential", &mut dav_credentials),
                ] {
                    if *stopping.borrow() {
                        break;
                    }
                    match authority.prune_expired(name, cursor.clone(), 32).await {
                        Ok(next) => *cursor = next,
                        Err(Error::ResourceExhausted(_) | Error::Conflict(_)) => {}
                        Err(error) => return Err(error),
                    }
                }
                if *stopping.borrow() {
                    break;
                }
                if let Some(files) = &files {
                    let (files, cursor, closing, reap) = (
                        files.clone(),
                        orphans,
                        closing.clone(),
                        Instant::now() >= ready,
                    );
                    let next = tokio::task::spawn_blocking(move || {
                        // PREPARING+DECISIONS is structurally capped at4096; active uploads cause try-lock retry.
                        files.reconcile()?;
                        if reap && !closing.load(Ordering::Acquire) {
                            files.resume_reclamation();
                            files.reap_orphans(cursor, 32)
                        } else {
                            Ok(cursor)
                        }
                    })
                    .await
                    .map_err(|_| {
                        Error::ResourceExhausted("orphan maintenance worker failed".into())
                    })?;
                    match next {
                        Ok(next) => orphans = next,
                        Err(
                            filesystem::model::Error::Resource
                            | filesystem::model::Error::Conflict
                            | filesystem::model::Error::Storage(Error::ResourceExhausted(_)),
                        ) => {}
                        Err(error) => return Err(Error::Backend(Box::new(error))),
                    }
                }
            }
            if let Some(files) = &files {
                files.suspend_reclamation();
            }
            Ok(())
        });
        Self { stop, task, closed }
    }
    pub async fn shutdown(self) -> Result<()> {
        self.closed.store(true, Ordering::Release);
        let _ = self.stop.send(true);
        self.task
            .await
            .map_err(|_| Error::ResourceExhausted("native maintenance task failed".into()))?
    }
}
