use crate::{
    manifest::{self, Record, Tag},
    server::Gateway,
    storage,
    wire::{self, Error, Reply, Result},
};
use serde_json::json;
use std::collections::BTreeMap;
fn page(fields: &BTreeMap<String, String>) -> Result<usize> {
    fields
        .get("n")
        .map(|n| {
            n.parse::<usize>()
                .map(|n| n.min(1000))
                .map_err(|_| Error::new(400, "UNKNOWN", "invalid page size"))
        })
        .unwrap_or(Ok(1000))
}
fn link(path: &str, n: usize, last: &str, extra: Option<(&str, &str)>) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("n", &n.to_string())
        .append_pair("last", last);
    if let Some((name, value)) = extra {
        query.append_pair(name, value);
    }
    format!("<{path}?{}>; rel=\"next\"", query.finish())
}
pub(crate) async fn tags(
    gateway: &Gateway,
    repo: String,
    fields: BTreeMap<String, String>,
) -> Result<Reply> {
    let n = page(&fields)?;
    let last = fields.get("last").cloned();
    if last.as_ref().is_some_and(|last| !wire::tag(last)) {
        return Err(Error::new(400, "MANIFEST_INVALID", "invalid last tag"));
    }
    let out_repo = repo.clone();
    let memory = gateway.json_memory_size(1024 * 1024).await?;
    let (tags, next, memory) = gateway
        .work(move |state| {
            let _memory = memory;
            if !storage::repo_exists(&state, &repo)? {
                return Err(Error::new(404, "NAME_UNKNOWN", "repository unknown"));
            }
            let prefix = manifest::tprefix(&repo);
            let mut cursor = last.as_ref().map(|tag| manifest::tkey(&repo, tag));
            let mut tags = Vec::new();
            let mut next = None;
            let mut scanned = 0;
            while tags.len() < n && scanned < 4096 {
                let batch = state.records.list(
                    &prefix,
                    cursor.as_deref(),
                    (n - tags.len()).clamp(1, 128),
                )?;
                if batch.keys.is_empty() {
                    break;
                }
                for key in &batch.keys {
                    cursor = Some(key.clone());
                    scanned += 1;
                    let Some((tag, _)) = storage::load::<Tag>(&state, key)? else {
                        continue;
                    };
                    next = Some(tag.name.clone());
                    if let Ok(record) = manifest::by_digest(&state, &repo, &tag.digest)
                        && record.incarnation == tag.incarnation
                    {
                        tags.push(tag.name);
                    }
                    if tags.len() >= n {
                        break;
                    }
                }
                if batch.next_cursor.is_none() {
                    next = None;
                    break;
                }
            }
            if n == 0 {
                next = None;
            } else if let Some(cursor) = &cursor
                && state
                    .records
                    .list(&prefix, Some(cursor), 1)?
                    .keys
                    .is_empty()
            {
                next = None;
            }
            Ok((tags, next, _memory))
        })
        .await?;
    let bytes = serde_json::to_vec(&json!({"name": out_repo, "tags": tags}))
        .map_err(|_| Error::new(500, "UNKNOWN", "failed to encode tags response"))?;
    let mut response = wire::reply(200, bytes, "application/json");
    if let Some(last) = next {
        wire::header(
            &mut response,
            "link",
            &link(&format!("/v2/{out_repo}/tags/list"), n, &last, None),
        );
    }
    Ok(wire::hold(response, memory))
}
pub(crate) async fn referrers(
    gateway: &Gateway,
    repo: String,
    digest: String,
    fields: BTreeMap<String, String>,
) -> Result<Reply> {
    let n = page(&fields)?.clamp(1, 128);
    let last = fields.get("last").cloned();
    if let Some(last) = &last {
        wire::digest(last)?;
    }
    let filter = fields.get("artifactType").cloned();
    if filter.as_ref().is_some_and(|value| value.len() > 256) {
        return Err(Error::new(400, "UNKNOWN", "artifact type too long"));
    }
    let out_repo = repo.clone();
    let out_digest = digest.clone();
    let out_filter = filter.clone();
    let memory = gateway.json_memory().await?;
    let (descriptors, next, memory) = gateway
        .work(move |state| {
            let _memory = memory;
            let prefix = manifest::fprefix(&repo, &digest);
            let mut cursor = last
                .as_ref()
                .map(|last| format!("{prefix}{}", wire::digest_hex(last)));
            let mut descriptors = Vec::new();
            let mut next = None;
            let mut scanned = 0;
            while descriptors.len() < n && scanned < 4096 {
                let batch = state.records.list(
                    &prefix,
                    cursor.as_deref(),
                    (n - descriptors.len()).clamp(1, 128),
                )?;
                if batch.keys.is_empty() {
                    break;
                }
                for key in &batch.keys {
                    cursor = Some(key.clone());
                    scanned += 1;
                    let Some((record, _)) = storage::load::<Record>(&state, key)? else {
                        continue;
                    };
                    next = Some(record.digest.clone());
                    if manifest::by_digest(&state, &repo, &record.digest).is_err()
                        || filter
                            .as_ref()
                            .is_some_and(|filter| record.artifact_type.as_ref() != Some(filter))
                    {
                        continue;
                    }
                    let mut descriptor =
                        json!({"mediaType":record.media,"size":record.size,"digest":record.digest});
                    if let Some(artifact) = record.artifact_type {
                        descriptor["artifactType"] = artifact.into();
                    }
                    if !record.annotations.is_empty() {
                        descriptor["annotations"] = serde_json::to_value(record.annotations)
                            .map_err(|_| {
                                Error::new(500, "UNKNOWN", "failed to encode manifest annotations")
                            })?;
                    }
                    descriptors.push(descriptor);
                    if descriptors.len() >= n {
                        break;
                    }
                }
                if batch.next_cursor.is_none() {
                    next = None;
                    break;
                }
            }
            if let Some(cursor) = &cursor
                && state
                    .records
                    .list(&prefix, Some(cursor), 1)?
                    .keys
                    .is_empty()
            {
                next = None;
            }
            Ok((descriptors, next, _memory))
        })
        .await?;
    let bytes = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": descriptors
    }))
    .map_err(|_| Error::new(500, "UNKNOWN", "failed to encode referrers response"))?;
    if bytes.len() > gateway.state.config.max_manifest_bytes {
        return Err(Error::new(413, "SIZE_INVALID", "referrers page too large"));
    }
    let mut response = wire::reply(200, bytes, "application/vnd.oci.image.index.v1+json");
    if out_filter.is_some() {
        wire::header(&mut response, "oci-filters-applied", "artifactType");
    }
    if let Some(last) = next {
        wire::header(
            &mut response,
            "link",
            &link(
                &format!("/v2/{out_repo}/referrers/{out_digest}"),
                n,
                &last,
                out_filter.as_deref().map(|value| ("artifactType", value)),
            ),
        );
    }
    Ok(wire::hold(response, memory))
}
pub(crate) async fn catalog(gateway: &Gateway, fields: BTreeMap<String, String>) -> Result<Reply> {
    let n = page(&fields)?;
    let last = fields.get("last").cloned();
    if let Some(last) = &last {
        wire::repository(last)?;
    }
    let memory = gateway.json_memory_size(1024 * 1024).await?;
    let (repositories, next, memory) = gateway
        .work(move |state| {
            let _memory = memory;
            let mut cursor =
                last.map(|last| format!("repo/{}", model::hex::encode(last.as_bytes())));
            let mut names = Vec::new();
            let mut next = None;
            while names.len() < n {
                let batch = state.records.list(
                    "repo/",
                    cursor.as_deref(),
                    (n - names.len()).clamp(1, 128),
                )?;
                if batch.keys.is_empty() {
                    break;
                }
                for key in batch.keys {
                    cursor = Some(key.clone());
                    let bytes = state
                        .records
                        .load(&key)?
                        .ok_or_else(|| Error::new(500, "UNKNOWN", "repository marker missing"))?;
                    let repo = std::str::from_utf8(&bytes)
                        .map_err(|_| Error::new(500, "UNKNOWN", "invalid repository marker"))?;
                    wire::repository(repo)?;
                    names.push(repo.to_owned());
                    next = Some(repo.to_owned());
                }
                if batch.next_cursor.is_none() {
                    next = None;
                    break;
                }
            }
            Ok((names, next, _memory))
        })
        .await?;
    let bytes = serde_json::to_vec(&json!({"repositories": repositories}))
        .map_err(|_| Error::new(500, "UNKNOWN", "failed to encode catalog response"))?;
    let mut response = wire::reply(200, bytes, "application/json");
    if let Some(last) = next {
        wire::header(&mut response, "link", &link("/v2/_catalog", n, &last, None));
    }
    Ok(wire::hold(response, memory))
}
