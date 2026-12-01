use super::{Record, Tag, by_digest, delete::Orphan, fkey, json, mkey, tkey};
use crate::{
    server::{Gateway, State},
    storage::{self, change, encoded, load},
    wire::{self, Error, Reply, Result},
};
use hyper::body::Body as _;

pub(super) struct PutManifestCommand {
    pub(super) repo: String,
    pub(super) reference: String,
    pub(super) headers: http::HeaderMap,
    pub(super) body: hyper::body::Incoming,
}

impl PutManifestCommand {
    pub(super) async fn execute(self, gateway: &Gateway) -> Result<Reply> {
        let max_bytes = gateway.state.config.max_manifest_bytes;
        let upper = self.body.size_hint().upper().unwrap_or(max_bytes as u64);
        if upper > max_bytes as u64 {
            return Err(Error::new(413, "SIZE_INVALID", "manifest too large"));
        }
        let charge = (upper as usize * 4)
            .saturating_add(65536)
            .min(max_bytes * 4);
        let memory = gateway.json_memory_size(charge).await?;
        let bytes = crate::server::manifest_bytes(self.body, max_bytes).await?;
        let media = extract_media_type(&self.headers)?;
        let location_repo = self.repo.clone();
        let repo = self.repo;
        let reference = self.reference;
        let (record, memory) = gateway
            .work(move |state| {
                let _memory = memory;
                let record = commit_manifest(&state, &repo, reference, &bytes, media.as_deref())?;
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
}

fn extract_media_type(headers: &http::HeaderMap) -> Result<Option<String>> {
    let Some(header) = headers.get("content-type") else {
        return Ok(None);
    };
    let raw = header.to_str().map_err(|_| Error::invalid_manifest())?;
    let head = raw.split_once(';').map_or(raw, |(head, _)| head).trim();
    Ok(Some(head.to_owned()))
}

fn commit_manifest(
    state: &State,
    repo: &str,
    reference: String,
    bytes: &[u8],
    media: Option<&str>,
) -> Result<Record> {
    let _guard = state.lock_repository(repo)?;
    let digest = wire::sha(bytes);
    if reference.starts_with("sha256:") && reference != digest {
        return Err(Error::new(
            400,
            "DIGEST_INVALID",
            "manifest bytes do not match requested digest",
        ));
    }
    let document = json::parse(bytes, media)?;
    verify_dependencies(state, repo, &document)?;
    let record = build_record(state, repo, &digest, bytes.len() as u64, document)?;
    stage_and_publish(state, repo, reference, bytes, &record)?;
    Ok(record)
}

fn verify_dependencies(state: &State, repo: &str, document: &json::Document) -> Result<()> {
    let is_index = document.is_index();
    for descriptor in document.dependencies() {
        if is_index {
            verify_index_child(state, repo, descriptor)?;
        }
        let size = resolve_dependency_size(state, repo, is_index, &descriptor.digest)?;
        if size != descriptor.size {
            return Err(Error::new(
                400,
                "MANIFEST_BLOB_UNKNOWN",
                "descriptor size does not match referenced content",
            ));
        }
    }
    Ok(())
}

fn verify_index_child(state: &State, repo: &str, descriptor: &json::Descriptor) -> Result<()> {
    let child = by_digest(state, repo, &descriptor.digest).map_err(|error| {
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
    Ok(())
}

fn resolve_dependency_size(state: &State, repo: &str, is_index: bool, digest: &str) -> Result<u64> {
    let key = if is_index {
        wire::manifest_key(repo, digest)
    } else {
        wire::blob_key(repo, digest)
    };
    match state.objects.head_object(state.config.dataset, &key) {
        Ok(object) => Ok(object.size),
        Err(model::Error::NotFound) if !is_index => crate::cdc::head_blob(state, repo, digest)?
            .ok_or_else(|| {
                Error::new(
                    400,
                    "MANIFEST_BLOB_UNKNOWN",
                    "referenced content absent from repository",
                )
            }),
        Err(model::Error::NotFound) => Err(Error::new(
            400,
            "MANIFEST_BLOB_UNKNOWN",
            "referenced content absent from repository",
        )),
        Err(error) => Err(error.into()),
    }
}

fn build_record(
    state: &State,
    repo: &str,
    digest: &str,
    byte_len: u64,
    document: json::Document,
) -> Result<Record> {
    let old = load::<Record>(state, &mkey(repo, digest))?;
    let incarnation = old
        .as_ref()
        .map(|(old, _)| old.incarnation.clone())
        .unwrap_or(wire::id()?);
    let artifact_type = document.artifact_type();
    Ok(Record {
        digest: digest.to_owned(),
        key: wire::manifest_key(repo, digest),
        size: byte_len,
        media: document.media,
        incarnation,
        subject: document.subject.map(|subject| subject.digest),
        artifact_type,
        annotations: document.annotations,
    })
}

fn stage_and_publish(
    state: &State,
    repo: &str,
    reference: String,
    bytes: &[u8],
    record: &Record,
) -> Result<()> {
    let mut changes = vec![
        storage::any(mkey(repo, &record.digest), Some(encoded(record)?)),
        storage::mark_repo(repo),
    ];
    if wire::tag(&reference) {
        changes.push(storage::any(
            tkey(repo, &reference),
            Some(encoded(&Tag {
                digest: record.digest.clone(),
                incarnation: record.incarnation.clone(),
                name: reference,
            })?),
        ));
    }
    if let Some(subject) = &record.subject {
        changes.push(storage::any(
            fkey(repo, subject, &record.digest),
            Some(encoded(record)?),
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
        repo: repo.to_owned(),
        digest: record.digest.clone(),
        key: record.key.clone(),
    };
    changes.push(storage::any(orphan_key.clone(), None));
    storage::preflight(&changes)?;
    state
        .records
        .apply(&[change(orphan_key, None, Some(encoded(&orphan)?))])?;
    state.objects.put_object(
        state.config.dataset,
        &record.key,
        &mut std::io::Cursor::new(bytes),
        model::ObjectCondition::Any,
        record.digest.as_bytes(),
    )?;
    state.records.apply(&changes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_media_type_strips_parameters() {
        let mut headers = http::HeaderMap::new();
        assert_eq!(extract_media_type(&headers).unwrap(), None);

        headers.insert(
            "content-type",
            http::HeaderValue::from_static(
                "application/vnd.oci.image.manifest.v1+json; charset=utf-8",
            ),
        );
        assert_eq!(
            extract_media_type(&headers).unwrap().as_deref(),
            Some("application/vnd.oci.image.manifest.v1+json")
        );
    }
}
