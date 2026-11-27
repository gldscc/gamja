//! Durable completion queue. One background lane leaves foreground metadata workers available.
use super::*;
use std::collections::BTreeSet;
use std::sync::Mutex;
#[derive(Default)]
pub(crate) struct Jobs {
    pub active: Mutex<BTreeSet<String>>,
    pub handles: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    pub changed: tokio::sync::Notify,
}
struct Running {
    jobs: Arc<Jobs>,
    id: String,
}
impl Drop for Running {
    fn drop(&mut self) {
        self.jobs
            .active
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.id);
        self.jobs.changed.notify_one();
    }
}
impl Uploads {
    /// Acknowledgement means durable acceptance; status remains available while finalizing.
    pub async fn complete(&self, target: Target, id: &str, sha256: String) -> S3Result<()> {
        use base64::Engine;
        if base64::engine::general_purpose::STANDARD
            .decode(&sha256)
            .map_or(true, |v| v.len() != 32)
        {
            return Err(s3s::s3_error!(BadDigest));
        }
        let g = self.gateway()?;
        let state = g.state.clone();
        let id = id.to_owned();
        let lock = state.upload_locks[super::super::super::session::stripe(&id)]
            .clone()
            .lock_owned()
            .await;
        g.blocking(move || {
            let _lock = lock;
            let mut upload =
                load_upload(&state, &id, &target.namespace, &target.key, &target.owner)?;
            if matches!(upload.value.phase, Phase::Done) {
                if upload.value.session.metadata.checksums.get("sha256") != Some(&sha256) {
                    return Err(s3s::s3_error!(BadDigest));
                }
                return Ok(());
            }
            if matches!(upload.value.phase, Phase::Aborting) {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            let meta = upload
                .value
                .web
                .as_mut()
                .ok_or_else(|| s3s::s3_error!(NoSuchUpload))?;
            if meta.completion.as_ref().is_some_and(|c| c != &sha256) {
                return Err(s3s::s3_error!(OperationAborted));
            }
            meta.completion = Some(sha256);
            meta.failure = None;
            save_upload(
                &state,
                &mut upload,
                &[missing(format!("w/{id}"), id.as_bytes().to_vec())],
            )
            .or_else(|failure| {
                // A retry observes the same durable checksum. Do not rewrite it with another value.
                if native(&state)?
                    .records
                    .load(&format!("w/{id}"))
                    .map_err(error)?
                    .is_some()
                {
                    Ok(())
                } else {
                    Err(failure)
                }
            })
        })
        .await?;
        self.kick().await
    }
    pub async fn kick(&self) -> S3Result<()> {
        let g = self.gateway()?;
        if g.state.closing.load(std::sync::atomic::Ordering::Acquire)
            || !g
                .state
                .web_jobs
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .is_empty()
        {
            return Ok(());
        }
        let state = g.state.clone();
        let next = g
            .blocking(move || {
                let page = native(&state)?.records.list("w/", None, 1).map_err(error)?;
                let Some(key) = page.keys.first() else {
                    return Ok(None);
                };
                let id = key
                    .strip_prefix("w/")
                    .ok_or_else(|| s3s::s3_error!(InternalError))?
                    .to_owned();
                let Some(u) = load::<Upload>(&state, &upload_key(&id))? else {
                    native(&state)?.records.remove(key).map_err(error)?;
                    return Ok(None);
                };
                let Some(checksum) = u.value.web.as_ref().and_then(|w| w.completion.clone()) else {
                    native(&state)?.records.remove(key).map_err(error)?;
                    return Ok(None);
                };
                if matches!(u.value.phase, Phase::Done | Phase::Aborting) {
                    native(&state)?.records.remove(key).map_err(error)?;
                    return Ok(None);
                }
                let target = Target {
                    namespace: u.value.session.bucket,
                    dataset: u.value.dataset,
                    key: u.value.session.key,
                    owner: u.value.session.owner,
                    lease: None,
                };
                Ok(Some((id, target, checksum)))
            })
            .await?;
        if let Some((id, target, checksum)) = next {
            let mut active = g
                .state
                .web_jobs
                .active
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if g.state.closing.load(std::sync::atomic::Ordering::Acquire) || !active.is_empty() {
                return Ok(());
            }
            active.insert(id.clone());
            let running = Running {
                jobs: g.state.web_jobs.clone(),
                id: id.clone(),
            };
            let uploads = self.clone();
            let background_gateway = g.clone();
            let handle = tokio::spawn(async move {
                let g = background_gateway;
                let _running = running;
                let outcome = uploads.finish(target, &id, checksum).await;
                let state = g.state.clone();
                let _result = g
                    .blocking(move || {
                        let Some(mut upload) = load::<Upload>(&state, &upload_key(&id))? else {
                            native(&state)?
                                .records
                                .remove(&format!("w/{id}"))
                                .map_err(error)?;
                            return Ok(());
                        };
                        if let Some(web) = &mut upload.value.web {
                            web.completion = None;
                            web.failure = outcome.err().map(|e| e.code().as_str().to_owned());
                        }
                        save_upload(&state, &mut upload, &[remove(format!("w/{id}"))])
                    })
                    .await;
                // Shutdown leaves the durable request for the next owner if metadata admission closed.
            });
            let mut handles = g
                .state
                .web_jobs
                .handles
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            handles.retain(|h| !h.is_finished());
            handles.push(handle);
        }
        Ok(())
    }
}
