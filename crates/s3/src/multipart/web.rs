//! Trusted in-process adapter over the same durable native multipart state machine.
mod jobs;
use super::{records::*, *};
use crate::{Config, Gateway};
use contracts::uploads::{Page, Part as WebPart, Session as WebSession, Source, Status};
pub(crate) use jobs::Jobs;
use model::ObjectVersion;
pub use s3s::S3Error as UploadError;
pub use s3s::dto::StreamingBlob;
use s3s::{S3Request, S3Result, dto::*};
use std::sync::{Arc, Weak};
#[derive(Clone)]
pub struct Target {
    pub namespace: String,
    pub dataset: u64,
    pub key: String,
    pub owner: String,
    pub lease: Option<Arc<dyn Send + Sync>>,
}
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Metadata {
    #[serde(default)]
    pub completion: Option<String>,
    #[serde(default)]
    pub failure: Option<String>,
    pub source: Source,
    pub part_bytes: u64,
    pub expected: Option<[u8; 32]>,
}
#[derive(Clone)]
pub(crate) struct Identity {
    pub target: Target,
    pub metadata: Option<Metadata>,
}
#[derive(Clone)]
pub(crate) struct Memory {
    pub _lease: Arc<parking_lot::Mutex<Option<Box<dyn Send>>>>,
}
#[derive(Clone)]
pub struct Uploads(Weak<crate::server::State>);
impl Gateway {
    pub fn native_uploads(
        storage: Arc<dyn contracts::ObjectService>,
        config: Config,
    ) -> model::Result<Self> {
        Self::build(storage, config, true)
    }
    pub fn uploads(&self) -> Uploads {
        Uploads(Arc::downgrade(&self.state))
    }
}
fn request<T>(input: T, target: Target, metadata: Option<Metadata>) -> S3Request<T> {
    let mut extensions = http::Extensions::new();
    extensions.insert(Identity { target, metadata });
    S3Request {
        input,
        method: http::Method::POST,
        uri: http::Uri::from_static("/"),
        headers: http::HeaderMap::new(),
        extensions,
        credentials: None,
        region: None,
        service: None,
        trailing_headers: None,
    }
}
fn view(upload: &Upload, ttl: u64) -> S3Result<WebSession> {
    let meta = upload
        .web
        .as_ref()
        .ok_or_else(|| s3s::s3_error!(NoSuchUpload))?;
    Ok(WebSession {
        id: upload.id.clone(),
        path: upload.session.key.clone(),
        source: meta.source.clone(),
        part_bytes: meta.part_bytes,
        expires_at: if meta.completion.is_some() && !matches!(upload.phase, Phase::Done) {
            None
        } else {
            Some(upload.session.touched.saturating_add(ttl))
        },
        status: if matches!(upload.phase, Phase::Done) {
            "done"
        } else if matches!(upload.phase, Phase::Aborting) {
            "aborting"
        } else if meta.failure.is_some() {
            "failed"
        } else if meta.completion.is_some() {
            "completing"
        } else {
            match upload.phase {
                Phase::Open => "open",
                Phase::Completing { .. } => "completing",
                Phase::Done => "done",
                Phase::Aborting => "aborting",
            }
        }
        .into(),
    })
}
pub fn part_bytes(size: u64) -> Option<u64> {
    if size == 0 {
        return None;
    }
    let mib = 1024 * 1024;
    let bytes = size.div_ceil(10000).max(8 * mib).div_ceil(mib) * mib;
    (bytes <= 5 * 1024 * 1024 * 1024).then_some(bytes)
}
impl Uploads {
    fn gateway(&self) -> S3Result<Gateway> {
        Ok(Gateway {
            background: false,
            state: self
                .0
                .upgrade()
                .ok_or_else(|| s3s::s3_error!(ServiceUnavailable))?,
        })
    }
    pub async fn begin(
        &self,
        target: Target,
        source: Source,
        expected: Option<ObjectVersion>,
    ) -> S3Result<WebSession> {
        let g = self.gateway()?;
        if source.size == 0
            || source.size > g.state.config.limits.max_object_bytes
            || source.name.is_empty()
            || source.name.len() > 255
            || source.fingerprint.len() != 64
            || !source.fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
            || source.content_type.len() > 1024
            || source.modified > i64::MAX as u64
        {
            return Err(s3s::s3_error!(InvalidArgument));
        }
        let part_bytes = part_bytes(source.size).ok_or_else(|| s3s::s3_error!(EntityTooLarge))?;
        let metadata = Metadata {
            completion: None,
            failure: None,
            source: source.clone(),
            part_bytes,
            expected: expected.map(|v| v.0),
        };
        let input = CreateMultipartUploadInput {
            bucket: target.namespace.clone(),
            key: target.key.clone(),
            content_type: Some(source.content_type),
            ..Default::default()
        };
        let response = super::create(&g, request(input, target.clone(), Some(metadata))).await?;
        let id = response
            .output
            .upload_id
            .ok_or_else(|| s3s::s3_error!(InternalError))?;
        self.status(target, &id, 0).await.map(|s| s.session)
    }
    pub async fn status(&self, target: Target, id: &str, after: i32) -> S3Result<Status> {
        if !(0..=10000).contains(&after) {
            return Err(s3s::s3_error!(InvalidArgument));
        }
        let g = self.gateway()?;
        let state = g.state.clone();
        let id = id.to_owned();
        g.blocking(move || {
            let upload = load_upload(&state, &id, &target.namespace, &target.key, &target.owner)?;
            if upload.value.dataset != target.dataset {
                return Err(s3s::s3_error!(NoSuchUpload));
            }
            let session = view(
                &upload.value,
                state.config.multipart.multipart_ttl.as_secs(),
            )?;
            if matches!(upload.value.phase, Phase::Done | Phase::Aborting)
                || upload
                    .value
                    .web
                    .as_ref()
                    .is_some_and(|w| w.completion.is_some())
            {
                return Ok(Status {
                    session,
                    parts: Vec::new(),
                    next_part: None,
                });
            }
            let page = state
                .config
                .multipart
                .persistent_state
                .records
                .list(&format!("p/{id}/"), Some(&part_key(&id, after)), 64)
                .map_err(error)?;
            let mut parts = Vec::new();
            for key in &page.keys {
                let number = key
                    .rsplit('/')
                    .next()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| s3s::s3_error!(InternalError))?;
                let Some(p) = load_part(&state, &upload.value, number)? else {
                    let current =
                        load_upload(&state, &id, &target.namespace, &target.key, &target.owner)?;
                    if matches!(current.value.phase, Phase::Done | Phase::Aborting)
                        || current
                            .value
                            .web
                            .as_ref()
                            .is_some_and(|w| w.completion.is_some())
                    {
                        return Ok(Status {
                            session: view(
                                &current.value,
                                state.config.multipart.multipart_ttl.as_secs(),
                            )?,
                            parts: Vec::new(),
                            next_part: None,
                        });
                    }
                    return Err(s3s::s3_error!(OperationAborted));
                };
                let p = p.value.part;
                parts.push(WebPart {
                    number,
                    size: p.bytes,
                    sha256: p
                        .checksums
                        .get("sha256")
                        .cloned()
                        .ok_or_else(|| s3s::s3_error!(InternalError))?,
                });
            }
            Ok(Status {
                session,
                next_part: page
                    .next_cursor
                    .and_then(|_| parts.last().map(|p| p.number)),
                parts,
            })
        })
        .await
    }
    pub async fn sessions(&self, target: Target, after: Option<String>) -> S3Result<Page> {
        let g = self.gateway()?;
        let state = g.state.clone();
        g.blocking(move || {
            let prefix = web_index_prefix(&target.namespace, &target.owner);
            if after
                .as_ref()
                .is_some_and(|a| a.len() > 5600 || !a.starts_with(&prefix))
            {
                return Err(s3s::s3_error!(InvalidArgument));
            }
            let page = state
                .config
                .multipart
                .persistent_state
                .records
                .list(&prefix, after.as_deref(), 20)
                .map_err(error)?;
            let mut sessions = Vec::new();
            for k in &page.keys {
                let id = {
                    let raw = state
                        .config
                        .multipart
                        .persistent_state
                        .records
                        .load(k)
                        .map_err(error)?
                        .ok_or_else(|| s3s::s3_error!(InternalError))?;
                    std::str::from_utf8(&raw)
                        .map_err(crate::server::internal)?
                        .to_owned()
                };
                let Some(upload) = load::<Upload>(&state, &upload_key(&id))? else {
                    continue;
                };
                if upload.value.web.is_some()
                    && upload.value.dataset == target.dataset
                    && upload.value.session.key.starts_with(&target.key)
                    && upload.value.session.owner == target.owner
                    && !matches!(upload.value.phase, Phase::Done | Phase::Aborting)
                {
                    sessions.push(view(
                        &upload.value,
                        state.config.multipart.multipart_ttl.as_secs(),
                    )?);
                }
            }
            Ok(Page {
                sessions,
                next_cursor: page.next_cursor,
            })
        })
        .await
    }
    pub async fn part(
        &self,
        target: Target,
        id: &str,
        number: i32,
        length: u64,
        sha256: String,
        body: StreamingBlob,
    ) -> S3Result<WebPart> {
        let status = self.status(target.clone(), id, 0).await?;
        let count = status
            .session
            .source
            .size
            .div_ceil(status.session.part_bytes);
        if number <= 0 || number as u64 > count {
            return Err(s3s::s3_error!(InvalidPart));
        }
        let expected = (status.session.source.size
            - (number as u64 - 1) * status.session.part_bytes)
            .min(status.session.part_bytes);
        if length != expected {
            return Err(s3s::s3_error!(IncompleteBody));
        }
        use base64::Engine;
        if base64::engine::general_purpose::STANDARD
            .decode(&sha256)
            .map_or(true, |b| b.len() != 32)
        {
            return Err(s3s::s3_error!(BadDigest));
        }
        let input = UploadPartInput {
            bucket: target.namespace.clone(),
            key: target.key.clone(),
            upload_id: id.into(),
            part_number: number,
            content_length: Some(length as i64),
            checksum_sha256: Some(sha256.clone()),
            body: Some(body),
            ..Default::default()
        };
        let mut r = request(input, target, None);
        r.headers.insert(
            contracts::headers::amz::CHECKSUM_SHA256,
            sha256.parse().map_err(|_| s3s::s3_error!(BadDigest))?,
        );
        super::upload(&self.gateway()?, r).await?;
        Ok(WebPart {
            number,
            size: length,
            sha256,
        })
    }
    pub(super) async fn finish(&self, target: Target, id: &str, sha256: String) -> S3Result<()> {
        let mut g = self.gateway()?;
        g.background = true;
        let state = g.state.clone();
        let inspect = target.clone();
        let upload_id = id.to_owned();
        let lease = g
            .state
            .config
            .admission
            .memory_reserve
            .as_ref()
            .map(|r| r(10000 * (std::mem::size_of::<CompletedPart>() + 128) + 128 * 1024))
            .transpose()
            .map_err(error)?;
        let memory = Memory {
            _lease: Arc::new(parking_lot::Mutex::new(lease)),
        };
        let selected_memory = memory.clone();
        let checksum = sha256.clone();
        let selected = g
            .blocking(move || {
                let _memory = selected_memory;
                let upload = load_upload(
                    &state,
                    &upload_id,
                    &inspect.namespace,
                    &inspect.key,
                    &inspect.owner,
                )?;
                if matches!(upload.value.phase, Phase::Done) {
                    if upload.value.session.metadata.checksums.get("sha256") != Some(&checksum) {
                        return Err(s3s::s3_error!(BadDigest));
                    }
                    return Ok(None);
                }
                let meta = upload
                    .value
                    .web
                    .as_ref()
                    .ok_or_else(|| s3s::s3_error!(NoSuchUpload))?;
                let count = meta.source.size.div_ceil(meta.part_bytes);
                if count > 10000 {
                    return Err(s3s::s3_error!(InvalidPart));
                }
                let mut selected = Vec::with_capacity(count as usize);
                for number in 1..=count {
                    let p = load_part(&state, &upload.value, number as i32)?
                        .ok_or_else(|| s3s::s3_error!(InvalidPart))?
                        .value
                        .part;
                    if p.bytes
                        != (meta.source.size - (number - 1) * meta.part_bytes).min(meta.part_bytes)
                    {
                        return Err(s3s::s3_error!(InvalidPart));
                    }
                    selected.push(CompletedPart {
                        part_number: Some(number as i32),
                        e_tag: Some(ETag::Strong(p.etag)),
                        ..Default::default()
                    });
                }
                Ok(Some(selected))
            })
            .await?;
        let Some(selected) = selected else {
            return Ok(());
        };
        let input = CompleteMultipartUploadInput {
            bucket: target.namespace.clone(),
            key: target.key.clone(),
            upload_id: id.into(),
            multipart_upload: Some(CompletedMultipartUpload {
                parts: Some(selected),
            }),
            checksum_sha256: Some(sha256),
            ..Default::default()
        };
        let mut r = request(input, target, None);
        r.extensions.insert(memory);
        let result = super::complete(&g, r).await;
        result.map(|_| ())
    }
    pub async fn abort(&self, target: Target, id: &str) -> S3Result<()> {
        let input = AbortMultipartUploadInput {
            bucket: target.namespace.clone(),
            key: target.key.clone(),
            upload_id: id.into(),
            ..Default::default()
        };
        super::abort(&self.gateway()?, request(input, target, None))
            .await
            .map(|_| ())
    }
    pub async fn cleanup(&self) -> S3Result<usize> {
        let g = self.gateway()?;
        let state = g.state.clone();
        g.blocking(move || super::cleanup_state(&state)).await
    }
}

/// Keeps lifecycle admission valid even while a protocol listener is disabled.
pub fn activity(
    persistent: crate::PersistentState,
) -> model::Result<Arc<dyn contracts::containers::UploadActivity>> {
    super::initialize(&persistent)?;
    Ok(Arc::new(Activity(persistent.records)))
}
struct Activity(Arc<dyn contracts::StateStore>);
impl contracts::containers::UploadActivity for Activity {
    fn has_pending(&self, dataset: model::DatasetId) -> model::Result<bool> {
        Ok(!self
            .0
            .list(&dataset_prefix(dataset.0), None, 1)?
            .keys
            .is_empty())
    }
}

#[cfg(test)]
mod tests;
