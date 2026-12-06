use contracts::{StateCondition, StateMutation};
use s3s::S3Result;
use serde::{Serialize, de::DeserializeOwned};

use super::*;

pub(crate) fn initialize(persistent: &crate::PersistentState) -> model::Result<u64> {
    if persistent.records.load("control")?.is_none() {
        if !persistent.records.list("", None, 1)?.keys.is_empty() {
            return Err(model::Error::Corruption(
                "native multipart control is missing".into(),
            ));
        }
        let bytes = serde_json::to_vec(&Control::default()).map_err(model::Error::backend)?;
        match persistent.records.apply(&[StateMutation {
            key: "control".to_owned(),
            condition: StateCondition::Missing,
            value: Some(bytes),
        }]) {
            Ok(()) | Err(model::Error::Conflict(_)) => {}
            Err(error) => return Err(error),
        }
    }
    let bytes = persistent
        .records
        .load("control")?
        .ok_or_else(|| model::Error::Corruption("missing multipart control".into()))?;
    if bytes.len() > 1024 {
        return Err(model::Error::Corruption(
            "oversized multipart control".into(),
        ));
    }
    let mut control: Control = serde_json::from_slice(&bytes)
        .map_err(|_| model::Error::Corruption("invalid multipart control".into()))?;
    if control.version != 1 {
        return Err(model::Error::Corruption(
            "unsupported multipart control".into(),
        ));
    }
    if !control.dataset_indexed {
        let mut after = None;
        loop {
            let page = persistent.records.list("u/", after.as_deref(), 32)?;
            let mut changes = Vec::new();
            for key in &page.keys {
                let bytes = persistent.records.load(key)?.ok_or_else(|| {
                    model::Error::Corruption(
                        "missing multipart upload during index migration".into(),
                    )
                })?;
                if bytes.len() > 60 * 1024 {
                    return Err(model::Error::Corruption(
                        "oversized multipart upload during index migration".into(),
                    ));
                }
                let upload: Upload = serde_json::from_slice(&bytes).map_err(|_| {
                    model::Error::Corruption(
                        "invalid multipart upload during index migration".into(),
                    )
                })?;
                if matches!(upload.phase, Phase::Open | Phase::Completing { .. }) {
                    changes.push(StateMutation {
                        key: dataset_key(&upload),
                        condition: StateCondition::Any,
                        value: Some(upload.id.into_bytes()),
                    });
                }
            }
            if !changes.is_empty() {
                persistent.records.apply(&changes)?;
            }
            after = page.next_cursor;
            if after.is_none() {
                break;
            }
        }
        control.dataset_indexed = true;
        let value = serde_json::to_vec(&control).map_err(model::Error::backend)?;
        persistent
            .records
            .apply(&[replacement("control".into(), &bytes, Some(value))])?;
    }
    Ok(control.bytes)
}

pub(super) fn encode(value: &impl Serialize) -> S3Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(crate::server::internal)?;
    if bytes.len() > 48 * 1024 {
        return Err(s3s::s3_error!(
            InvalidRequest,
            "Native multipart record exceeds bound"
        ));
    }
    Ok(bytes)
}
pub(super) fn load<T: DeserializeOwned>(
    state: &crate::server::State,
    key: &str,
) -> S3Result<Option<Loaded<T>>> {
    let Some(bytes) = state
        .config
        .multipart
        .persistent_state
        .records
        .load(key)
        .map_err(error)?
    else {
        return Ok(None);
    };
    if bytes.len() > 60 * 1024 {
        return Err(s3s::s3_error!(
            InternalError,
            "Oversized native multipart record"
        ));
    }
    let value = serde_json::from_slice(&bytes).map_err(crate::server::internal)?;
    Ok(Some(Loaded { value, bytes }))
}
pub(super) fn replacement(key: String, old: &[u8], value: Option<Vec<u8>>) -> StateMutation {
    StateMutation {
        key,
        condition: StateCondition::Revision(model::ChunkId::from_bytes(old)),
        value,
    }
}
pub(super) fn missing(key: String, value: Vec<u8>) -> StateMutation {
    StateMutation {
        key,
        condition: StateCondition::Missing,
        value: Some(value),
    }
}
pub(super) fn remove(key: String) -> StateMutation {
    StateMutation {
        key,
        condition: StateCondition::Any,
        value: None,
    }
}
pub(super) fn apply(state: &crate::server::State, changes: &[StateMutation]) -> model::Result<()> {
    if changes.is_empty()
        || changes.len() > contracts::state::MAX_STATE_MUTATIONS
        || changes.iter().any(|change| {
            change.key.is_empty()
                || change.key.len() > contracts::state::MAX_STATE_KEY_BYTES
                || change
                    .value
                    .as_ref()
                    .is_some_and(|bytes| bytes.len() > contracts::state::MAX_ATOMIC_STATE_BYTES)
        })
    {
        return Err(model::Error::InvalidArgument(
            "invalid native multipart batch".into(),
        ));
    }
    state
        .config
        .multipart
        .persistent_state
        .records
        .apply(changes)
}
pub(super) fn error(error: model::Error) -> s3s::S3Error {
    match error {
        model::Error::Conflict(_) => s3s::s3_error!(OperationAborted),
        other => crate::object::storage_error(other),
    }
}
pub(super) fn request_branch_scope() -> S3Result<Option<contracts::branch::BranchSelector>> {
    let Some(sel) = crate::server::current_request_scope::<contracts::branch::BranchSelector>()
    else {
        return Ok(None);
    };
    sel.validate().map_err(error)?;
    if sel.as_of_ms.is_some() {
        return Err(s3s::s3_error!(
            InvalidArgument,
            "cannot mutate historical x-gamja-as-of branch view"
        ));
    }
    if sel.is_main_latest() {
        Ok(None)
    } else {
        Ok(Some((*sel).clone()))
    }
}

pub(super) fn with_upload_branch<R>(
    branch: Option<&contracts::branch::BranchSelector>,
    f: impl FnOnce() -> R,
) -> R {
    let scope =
        branch.map(|branch| std::sync::Arc::new(branch.clone()) as crate::server::RequestScope);
    crate::server::with_request_scope_sync(scope, f)
}

pub(super) fn load_upload(
    state: &crate::server::State,
    id: &str,
    bucket: &str,
    key: &str,
    owner: &str,
) -> S3Result<Loaded<Upload>> {
    crate::server::safe_id(id)?;
    let req_branch = request_branch_scope()?;
    let upload =
        load::<Upload>(state, &upload_key(id))?.ok_or_else(|| s3s::s3_error!(NoSuchUpload))?;
    if upload.value.id != id
        || upload.value.session.version != 1
        || upload.value.session.bucket != bucket
        || upload.value.session.key != key
        || upload.value.session.owner != owner
        || (req_branch.is_some() && req_branch != upload.value.session.branch)
        || (!(state.internal && upload.value.web.is_some())
            && crate::authentication::resolve_bucket(state, bucket)
                .ok()
                .map(|dataset| dataset.0)
                != Some(upload.value.dataset))
    {
        return Err(s3s::s3_error!(NoSuchUpload));
    }
    Ok(upload)
}
pub(super) fn control(state: &crate::server::State) -> S3Result<Loaded<Control>> {
    let control =
        load::<Control>(state, "control")?.ok_or_else(|| s3s::s3_error!(InternalError))?;
    if control.value.version != 1 {
        return Err(s3s::s3_error!(InternalError));
    }
    Ok(control)
}
pub(super) fn touch_changes(upload: &Upload, old_ttl: &str, changes: &mut Vec<StateMutation>) {
    let ttl = ttl_key(upload);
    if ttl != old_ttl {
        changes.push(remove(old_ttl.to_owned()));
        changes.push(missing(ttl, upload.id.as_bytes().to_vec()));
    }
}
pub(super) fn save_upload(
    state: &crate::server::State,
    upload: &mut Loaded<Upload>,
    extra: &[StateMutation],
) -> S3Result<()> {
    let old: Upload = serde_json::from_slice(&upload.bytes).map_err(crate::server::internal)?;
    upload.value.sequence = old
        .sequence
        .checked_add(1)
        .ok_or_else(|| s3s::s3_error!(InternalError))?;
    let bytes = encode(&upload.value)?;
    let mut changes = vec![replacement(
        upload_key(&upload.value.id),
        &upload.bytes,
        Some(bytes.clone()),
    )];
    touch_changes(&upload.value, &ttl_key(&old), &mut changes);
    changes.extend_from_slice(extra);
    apply(state, &changes).map_err(error)?;
    upload.bytes = bytes.into();
    Ok(())
}

pub(super) fn load_part(
    state: &crate::server::State,
    upload: &Upload,
    number: i32,
) -> S3Result<Option<Loaded<PartRecord>>> {
    let Some(part) = load::<PartRecord>(state, &part_key(&upload.id, number))? else {
        return Ok(None);
    };
    if part.value.dataset != upload.dataset
        || part.value.part.version != 1
        || part.value.part.number != number
        || part.value.part.bytes > state.config.limits.max_object_bytes
        || part.value.part.etag.len() != 32
        || !part
            .value
            .part
            .etag
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        || part.value.part.checksums.len() > 5
    {
        return Err(s3s::s3_error!(InternalError));
    }
    crate::server::safe_id(&part.value.part.data)?;
    Ok(Some(part))
}
