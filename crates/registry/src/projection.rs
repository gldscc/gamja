#![forbid(unsafe_code)]
//! Zero-copy OCI `repository:reference` -> `MountProjectionSpec` chunk manifest extractor.
//!
//! Extracts existing [`model::PreparedReceipt`]s from published single-object or FastCDC-deduplicated
//! OCI layers without copying a single payload byte (`copied_bytes == 0`).

use crate::{cdc, manifest, server::Gateway, wire};
use contracts::{
    ObjectService, StateStore,
    unified_view::{
        MountProjectionSpec, ProjectedChunkSpan, ProjectedSourceObject, ProjectionId,
        ProjectionMode, ProjectionRbacScope, ProjectionSource, normalize_relative_path,
    },
};
use model::{DatasetId, Error, ObjectReference, Result};
use std::collections::BTreeSet;

const OCI_TITLE_ANNOTATION: &str = "org.opencontainers.image.title";

/// Configuration for projecting an OCI `repository:reference` into a zero-copy POSIX mount.
#[derive(Clone, Debug)]
pub struct OciProjectionOptions {
    pub projection_id: ProjectionId,
    pub export_path: String,
    pub mode: ProjectionMode,
    pub rbac: ProjectionRbacScope,
    pub include_config: bool,
}

impl Gateway {
    /// Extract a zero-copy [`MountProjectionSpec`] for `repository:reference` (`0` bytes copied).
    pub async fn extract_projection(
        &self,
        repository: String,
        reference: String,
        options: OciProjectionOptions,
    ) -> Result<MountProjectionSpec> {
        self.work(move |state| {
            extract_oci_projection_spec(
                state.objects.as_ref(),
                state.records.as_ref(),
                state.config.dataset,
                &repository,
                &reference,
                options,
            )
            .map_err(crate::wire::Error::from)
        })
        .await
        .map_err(|err| match err.status {
            404 => Error::NotFound,
            400 => Error::InvalidArgument(err.message),
            401 | 403 => Error::Unauthorized,
            _ => Error::Backend(Box::new(std::io::Error::other(err.message))),
        })
    }
}

/// Extract a zero-copy [`MountProjectionSpec`] from an OCI manifest stored in `objects` + `records`.
pub fn extract_oci_projection_spec(
    objects: &dyn ObjectService,
    records: &dyn StateStore,
    dataset: DatasetId,
    repository: &str,
    reference: &str,
    options: OciProjectionOptions,
) -> Result<MountProjectionSpec> {
    wire::repository(repository).map_err(|_| Error::InvalidArgument("invalid OCI repository"))?;
    if !wire::tag(reference) && wire::digest(reference).is_err() {
        return Err(Error::InvalidArgument("invalid OCI manifest reference"));
    }

    let record = resolve_manifest_record(records, repository, reference)?;
    let manifest_obj = objects.head_object(dataset, &record.key)?;
    let mut manifest_bytes = Vec::with_capacity(manifest_obj.size as usize);
    objects.get_range(&manifest_obj, 0, manifest_obj.size, &mut manifest_bytes)?;
    let doc = manifest::json::parse(&manifest_bytes, Some(&record.media))
        .map_err(|_| Error::InvalidArgument("invalid OCI manifest document"))?;
    if doc.is_index() {
        return Err(Error::InvalidArgument(
            "cannot project OCI image index directly; select a manifest digest",
        ));
    }

    let mut used_paths = BTreeSet::new();
    let mut entries = Vec::new();
    if options.include_config
        && let Some(config) = &doc.config
    {
        let path = unique_logical_path(&mut used_paths, "config.json".to_owned());
        entries.push(extract_blob_object(
            objects,
            records,
            dataset,
            repository,
            &config.digest,
            config.size,
            path,
        )?);
    }

    for (idx, layer) in doc.layers().iter().enumerate() {
        let candidate = layer
            .annotations
            .get(OCI_TITLE_ANNOTATION)
            .and_then(|raw| normalize_relative_path(raw).ok())
            .map(|segs| segs.join("/"))
            .unwrap_or_else(|| format!("layers/{:02}-{}.bin", idx, &layer.digest[7..19]));
        let path = unique_logical_path(&mut used_paths, candidate);
        entries.push(extract_blob_object(
            objects,
            records,
            dataset,
            repository,
            &layer.digest,
            layer.size,
            path,
        )?);
    }

    let spec = MountProjectionSpec {
        projection_id: options.projection_id,
        export_path: options.export_path,
        source: ProjectionSource::OciRepositoryTag {
            repository: repository.to_owned(),
            reference: reference.to_owned(),
        },
        mode: options.mode,
        rbac: options.rbac,
        entries,
    };
    spec.validate()?;
    Ok(spec)
}

fn resolve_manifest_record(
    records: &dyn StateStore,
    repo: &str,
    reference: &str,
) -> Result<manifest::Record> {
    let digest = if reference.starts_with("sha256:") {
        reference.to_owned()
    } else {
        let raw_tag = records
            .load(&manifest::tkey(repo, reference))?
            .ok_or(Error::NotFound)?;
        let tag: manifest::Tag = serde_json::from_slice(&raw_tag)
            .map_err(|_| Error::Corruption("invalid registry tag record".into()))?;
        let raw_rec = records
            .load(&manifest::mkey(repo, &tag.digest))?
            .ok_or(Error::NotFound)?;
        let rec: manifest::Record = serde_json::from_slice(&raw_rec)
            .map_err(|_| Error::Corruption("invalid registry manifest record".into()))?;
        if rec.incarnation != tag.incarnation {
            return Err(Error::NotFound);
        }
        return Ok(rec);
    };
    let raw = records
        .load(&manifest::mkey(repo, &digest))?
        .ok_or(Error::NotFound)?;
    serde_json::from_slice(&raw)
        .map_err(|_| Error::Corruption("invalid registry manifest record".into()))
}

fn extract_blob_object(
    objects: &dyn ObjectService,
    records: &dyn StateStore,
    dataset: DatasetId,
    repo: &str,
    digest: &str,
    expected_size: u64,
    logical_path: String,
) -> Result<ProjectedSourceObject> {
    if expected_size == 0 {
        return Ok(ProjectedSourceObject {
            logical_path,
            size_bytes: 0,
            chunks: Vec::new(),
        });
    }

    if let Some((total_bytes, cdc_spans)) =
        cdc::load_blob_from_ports(objects, records, dataset, repo, digest)?
    {
        if total_bytes != expected_size {
            return Err(Error::Corruption("OCI CDC layer size mismatch".into()));
        }
        let mut chunks = Vec::with_capacity(cdc_spans.len());
        for span in cdc_spans {
            let obj = objects.head_object(dataset, &cdc::chunk_object_key(&span.chunk_sha256))?;
            let ObjectReference::Blob(receipt) = obj.reference else {
                return Err(Error::InvalidArgument(
                    "projected OCI CDC chunk must be blob-backed",
                ));
            };
            chunks.push(ProjectedChunkSpan::from_receipt(
                span.offset,
                span.length,
                &receipt,
            ));
        }
        return Ok(ProjectedSourceObject {
            logical_path,
            size_bytes: total_bytes,
            chunks,
        });
    }

    let obj = objects.head_object(dataset, &wire::blob_key(repo, digest))?;
    if obj.size != expected_size {
        return Err(Error::Corruption("OCI layer size mismatch".into()));
    }
    let ObjectReference::Blob(receipt) = obj.reference else {
        return Err(Error::InvalidArgument(
            "projected OCI blob must be blob-backed for zero-copy projection",
        ));
    };
    Ok(ProjectedSourceObject {
        logical_path,
        size_bytes: obj.size,
        chunks: vec![ProjectedChunkSpan::from_receipt(0, obj.size, &receipt)],
    })
}

fn unique_logical_path(used: &mut BTreeSet<String>, candidate: String) -> String {
    if used.insert(candidate.clone()) {
        return candidate;
    }
    for n in 1..4096 {
        let alt = format!("{candidate}.{n}");
        if used.insert(alt.clone()) {
            return alt;
        }
    }
    candidate
}
