pub(crate) mod json;
use crate::{
    server::{Gateway, State, shard},
    storage::{self, change, encoded, load},
    wire::{self, Error, Reply, Result},
};
use hyper::body::Body as _;
use serde::{Deserialize, Serialize};
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Record {
    pub digest: String,
    pub key: String,
    pub media: String,
    pub size: u64,
    pub incarnation: String,
    pub subject: Option<String>,
    pub artifact_type: Option<String>,
    pub annotations: std::collections::BTreeMap<String, String>,
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Tag {
    pub digest: String,
    pub incarnation: String,
    pub name: String,
}
pub(crate) fn mkey(repo: &str, digest: &str) -> String {
    format!("m/{}/{}", hex::encode(repo), wire::digest_hex(digest))
}
pub(crate) fn tprefix(repo: &str) -> String {
    format!("t/{}/", hex::encode(repo))
}
pub(crate) fn tkey(repo: &str, tag: &str) -> String {
    format!("{}{}!{}", tprefix(repo), tag.to_ascii_lowercase(), tag)
}
pub(crate) fn fprefix(repo: &str, subject: &str) -> String {
    format!("f/{}/{}/", hex::encode(repo), wire::digest_hex(subject))
}
fn fkey(repo: &str, subject: &str, digest: &str) -> String {
    format!("{}{}", fprefix(repo, subject), wire::digest_hex(digest))
}
pub(crate) fn by_digest(state: &State, repo: &str, digest: &str) -> Result<Record> {
    load::<Record>(state, &mkey(repo, digest))?
        .map(|(record, _)| record)
        .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "manifest unknown in repository"))
}
pub(crate) fn resolve(state: &State, repo: &str, reference: &str) -> Result<Record> {
    if reference.starts_with("sha256:") {
        return by_digest(state, repo, reference);
    }
    let (tag, _) = load::<Tag>(state, &tkey(repo, reference))?
        .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "manifest tag unknown"))?;
    let record = by_digest(state, repo, &tag.digest)?;
    if record.incarnation != tag.incarnation {
        return Err(Error::new(
            404,
            "MANIFEST_UNKNOWN",
            "manifest tag no longer exists",
        ));
    }
    Ok(record)
}
pub(crate) async fn handle(
    gateway: &Gateway,
    repo: String,
    reference: String,
    method: http::Method,
    headers: http::HeaderMap,
    body: hyper::body::Incoming,
) -> Result<Reply> {
    if !wire::tag(&reference) && wire::digest(&reference).is_err() {
        return Err(
            if matches!(method, http::Method::GET | http::Method::HEAD) {
                Error::new(404, "MANIFEST_UNKNOWN", "manifest reference unknown")
            } else {
                Error::new(400, "MANIFEST_INVALID", "invalid manifest reference")
            },
        );
    }
    match method {
        http::Method::PUT => {
            let upper = body
                .size_hint()
                .upper()
                .unwrap_or(gateway.state.config.max_manifest_bytes as u64);
            if upper > gateway.state.config.max_manifest_bytes as u64 {
                return Err(Error::new(413, "SIZE_INVALID", "manifest too large"));
            }
            let charge = (upper as usize * 4)
                .saturating_add(65536)
                .min(gateway.state.config.max_manifest_bytes * 4);
            let memory = gateway.json_memory_size(charge).await?;
            let bytes =
                crate::server::manifest_bytes(body, gateway.state.config.max_manifest_bytes)
                    .await?;
            let media = headers
                .get("content-type")
                .map(|value| value.to_str())
                .transpose()
                .map_err(|_| Error::invalid_manifest())?
                .map(|value| {
                    value
                        .split_once(';')
                        .map_or(value, |(head, _)| head)
                        .trim()
                        .to_owned()
                });
            let location_repo = repo.clone();
            let (record, memory) = gateway
                .work(move |state| {
                    let _memory = memory;
                    let _guard = state.repositories[shard(&repo)]
                        .lock()
                        .map_err(|_| Error::busy())?;
                    let digest = wire::sha(&bytes);
                    if reference.starts_with("sha256:") && reference != digest {
                        return Err(Error::new(
                            400,
                            "DIGEST_INVALID",
                            "manifest bytes do not match requested digest",
                        ));
                    }
                    let document = json::parse(&bytes, media.as_deref())?;
                    for descriptor in document.dependencies() {
                        if document.is_index() {
                            let child =
                                by_digest(&state, &repo, &descriptor.digest).map_err(|error| {
                                    if error.status == 404 {
                                        Error::new(
                                            400,
                                            "MANIFEST_BLOB_UNKNOWN",
                                            "referenced manifest is not published",
                                        )
                                    } else {
                                        error
                                    }
                                })?;
                            if child.size != descriptor.size || child.media != descriptor.media {
                                return Err(Error::new(
                                    400,
                                    "MANIFEST_BLOB_UNKNOWN",
                                    "index descriptor differs from published manifest",
                                ));
                            }
                        }
                        let key = if document.is_index() {
                            wire::manifest_key(&repo, &descriptor.digest)
                        } else {
                            wire::blob_key(&repo, &descriptor.digest)
                        };
                        let size = match state.objects.head_object(state.config.dataset, &key) {
                            Ok(object) => object.size,
                            Err(model::Error::NotFound) if !document.is_index() => {
                                match crate::cdc::head_blob(&state, &repo, &descriptor.digest)? {
                                    Some(size) => size,
                                    None => {
                                        return Err(Error::new(
                                            400,
                                            "MANIFEST_BLOB_UNKNOWN",
                                            "referenced content absent from repository",
                                        ));
                                    }
                                }
                            }
                            Err(model::Error::NotFound) => {
                                return Err(Error::new(
                                    400,
                                    "MANIFEST_BLOB_UNKNOWN",
                                    "referenced content absent from repository",
                                ));
                            }
                            Err(error) => return Err(error.into()),
                        };
                        if size != descriptor.size {
                            return Err(Error::new(
                                400,
                                "MANIFEST_BLOB_UNKNOWN",
                                "descriptor size does not match referenced content",
                            ));
                        }
                    }
                    let old = load::<Record>(&state, &mkey(&repo, &digest))?;
                    let incarnation = old
                        .as_ref()
                        .map(|(old, _)| old.incarnation.clone())
                        .unwrap_or(wire::id()?);
                    let record = Record {
                        digest: digest.clone(),
                        key: wire::manifest_key(&repo, &digest),
                        size: bytes.len() as u64,
                        media: document.media.clone(),
                        incarnation,
                        subject: document
                            .subject
                            .as_ref()
                            .map(|subject| subject.digest.clone()),
                        artifact_type: document.artifact_type(),
                        annotations: document.annotations,
                    };
                    let mut changes = vec![
                        storage::any(mkey(&repo, &digest), Some(encoded(&record)?)),
                        storage::mark_repo(&repo),
                    ];
                    if wire::tag(&reference) {
                        changes.push(storage::any(
                            tkey(&repo, &reference),
                            Some(encoded(&Tag {
                                digest: digest.clone(),
                                incarnation: record.incarnation.clone(),
                                name: reference,
                            })?),
                        ));
                    }
                    if let Some(subject) = &record.subject {
                        changes.push(storage::any(
                            fkey(&repo, subject, &digest),
                            Some(encoded(&record)?),
                        ));
                    }
                    // Validate all escaped metadata/batch bytes before any body namespace write.
                    storage::preflight(&changes)?;
                    let orphan_key = format!(
                        "manifest-gc/{:020}/{}",
                        storage::now() + state.config.upload_ttl.as_secs(),
                        wire::id()?
                    );
                    let orphan = Orphan {
                        repo: repo.clone(),
                        digest: digest.clone(),
                        key: record.key.clone(),
                    };
                    changes.push(storage::any(orphan_key.clone(), None));
                    storage::preflight(&changes)?;
                    state.records.apply(&[change(
                        orphan_key.clone(),
                        None,
                        Some(encoded(&orphan)?),
                    )])?;
                    state.objects.put_object(
                        state.config.dataset,
                        &record.key,
                        &mut std::io::Cursor::new(&bytes),
                        model::ObjectCondition::Any,
                        digest.as_bytes(),
                    )?;
                    state.records.apply(&changes)?;
                    Ok((record, _memory))
                })
                .await?;
            let mut response = wire::empty(201);
            wire::header(
                &mut response,
                "location",
                &gateway.location(&format!("/v2/{location_repo}/manifests/{}", record.digest)),
            );
            wire::header(&mut response, "docker-content-digest", &record.digest);
            if let Some(subject) = record.subject {
                wire::header(&mut response, "oci-subject", &subject);
            }
            drop(memory);
            Ok(response)
        }
        http::Method::GET | http::Method::HEAD => {
            let head = method == http::Method::HEAD;
            let record = gateway
                .work(move |state| resolve(&state, &repo, &reference))
                .await?;
            if let Some(accept) = headers.get("accept") {
                let accept = accept.to_str().map_err(|_| Error::invalid_manifest())?;
                if !accept.split(',').any(|value| {
                    let value = value.split_once(';').map_or(value, |(head, _)| head).trim();
                    value == "*/*" || value == record.media || value == "application/*"
                }) {
                    return Err(Error::new(
                        406,
                        "MANIFEST_UNKNOWN",
                        "manifest media type not acceptable",
                    ));
                }
            }
            let key = record.key.clone();
            if !head {
                let opened = gateway.open_object(key).await?;
                if opened.read.object.size != record.size {
                    return Err(Error::new(500, "UNKNOWN", "manifest size mismatch"));
                }
                return gateway.owned_object_reply(opened, record.media, record.digest, None);
            }
            let object = gateway
                .work(move |state| {
                    state
                        .objects
                        .head_object(state.config.dataset, &key)
                        .map_err(Into::into)
                })
                .await?;
            if object.size != record.size {
                return Err(Error::new(500, "UNKNOWN", "manifest size mismatch"));
            }
            gateway
                .object_reply(object, record.media, record.digest, head, None)
                .await
        }
        http::Method::DELETE => {
            gateway
                .work(move |state| remove(&state, &repo, &reference, None))
                .await?;
            Ok(wire::empty(202))
        }
        _ => Err(Error::new(
            405,
            "UNSUPPORTED",
            "manifest operation unsupported",
        )),
    }
}

pub(crate) fn revision(raw: &[u8]) -> String {
    hex::encode(model::ChunkId::from_bytes(raw).0)
}
pub(crate) fn remove(
    state: &State,
    repo: &str,
    reference: &str,
    expected: Option<&str>,
) -> Result<()> {
    let _guard = state.repositories[shard(repo)]
        .lock()
        .map_err(|_| Error::busy())?;
    if wire::tag(reference) {
        let key = tkey(repo, reference);
        let (_, raw) = load::<Tag>(state, &key)?
            .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "tag unknown"))?;
        if expected.is_some_and(|e| e != revision(&raw)) {
            return Err(Error::new(412, "UNKNOWN", "tag changed"));
        }
        state.records.apply(&[change(key, Some(&raw), None)])?;
        return Ok(());
    }
    wire::digest(reference)?;
    let (record, raw) = load::<Record>(state, &mkey(repo, reference))?
        .ok_or_else(|| Error::new(404, "MANIFEST_UNKNOWN", "manifest unknown"))?;
    if expected.is_some_and(|e| e != revision(&raw)) {
        return Err(Error::new(412, "UNKNOWN", "manifest changed"));
    }
    let mut changes = vec![change(mkey(repo, reference), Some(&raw), None)];
    if let Some(subject) = &record.subject {
        changes.push(storage::any(fkey(repo, subject, reference), None));
    }
    state.records.apply(&changes)?;
    state.objects.delete_object(
        state.config.dataset,
        &record.key,
        model::ObjectCondition::Any,
    )?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Orphan {
    repo: String,
    digest: String,
    key: String,
}
pub(crate) fn cleanup(state: &State, limit: usize) -> Result<()> {
    for entry in state.records.list("manifest-gc/", None, limit)?.keys {
        let expires = entry
            .split('/')
            .nth(1)
            .and_then(|value| value.parse::<u64>().ok())
            .ok_or_else(|| Error::new(500, "UNKNOWN", "invalid manifest cleanup index"))?;
        if expires > storage::now() {
            break;
        }
        let Some((orphan, raw)) = load::<Orphan>(state, &entry)? else {
            continue;
        };
        let _guard = state.repositories[shard(&orphan.repo)]
            .lock()
            .map_err(|_| Error::busy())?;
        match by_digest(state, &orphan.repo, &orphan.digest) {
            Ok(_) => {}
            Err(error) if error.status == 404 => {
                match state.objects.delete_object(
                    state.config.dataset,
                    &orphan.key,
                    model::ObjectCondition::Any,
                ) {
                    Ok(()) | Err(model::Error::NotFound) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            Err(error) => return Err(error),
        }
        state.records.apply(&[change(entry, Some(&raw), None)])?;
    }
    Ok(())
}
