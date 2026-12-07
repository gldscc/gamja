//! S3 protocol adapter over the canonical [`contracts::object_condition::ObjectCondition`] SSOT.

use contracts::{
    object_condition::{
        ETagCondition as ContractETagCondition, ObjectCondition as ContractCondition,
        PreconditionError,
    },
    object_meta::ObjectMeta,
};
use model::{ObjectCondition as StorageCondition, ObjectInfo};
use s3s::{
    S3Error, S3Result,
    dto::{ETag, ETagCondition, Timestamp},
};

/// S3 conditional precondition wrapper delegating all evaluation to [`ContractCondition`].
#[derive(Clone, Debug, Default)]
pub(crate) struct ObjectCondition(ContractCondition);

fn to_contract_etag(cond: ETagCondition) -> ContractETagCondition {
    match cond {
        ETagCondition::Any => ContractETagCondition::Any,
        ETagCondition::ETag(ETag::Strong(s)) => ContractETagCondition::Strong(s),
        ETagCondition::ETag(ETag::Weak(s)) => ContractETagCondition::Weak(s),
    }
}

fn map_err(err: PreconditionError) -> S3Error {
    match err {
        PreconditionError::PreconditionFailed => s3s::s3_error!(PreconditionFailed),
        PreconditionError::NotModified => s3s::s3_error!(NotModified),
        PreconditionError::UnsupportedDatePrecondition => s3s::s3_error!(NotImplemented),
    }
}

impl ObjectCondition {
    /// Construct from ETag-only preconditions (`PutObject`, `CopyObject` destination, `CompleteMultipartUpload`).
    pub(crate) fn from_etags(
        if_match: Option<ETagCondition>,
        if_none_match: Option<ETagCondition>,
    ) -> Self {
        Self(ContractCondition::from_etags(
            if_match.map(to_contract_etag),
            if_none_match.map(to_contract_etag),
        ))
    }

    /// Construct and validate all four S3 conditional headers, rejecting unsupported date
    /// preconditions fail-closed with `501 NotImplemented`.
    pub(crate) fn parse(
        if_match: Option<ETagCondition>,
        if_none_match: Option<ETagCondition>,
        if_modified_since: Option<Timestamp>,
        if_unmodified_since: Option<Timestamp>,
    ) -> S3Result<Self> {
        ContractCondition::parse_strict(
            if_match.map(to_contract_etag),
            if_none_match.map(to_contract_etag),
            if_modified_since.map(|_| 0),
            if_unmodified_since.map(|_| 0),
        )
        .map(Self)
        .map_err(map_err)
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Evaluate read preconditions (`GetObject` / `HeadObject`):
    /// `If-Match` failure -> `412 PreconditionFailed`; `If-None-Match` match -> `304 NotModified`.
    pub(crate) fn evaluate_read(&self, etag: &str) -> S3Result<()> {
        self.0.evaluate_read(etag).map_err(map_err)
    }

    /// Evaluate copy-source preconditions (`CopyObject` / `UploadPartCopy`):
    /// any mismatch or `If-None-Match` hit -> `412 PreconditionFailed`.
    pub(crate) fn evaluate_source(&self, etag: &str) -> S3Result<()> {
        self.0.evaluate_source(etag).map_err(map_err)
    }

    /// Resolve a target write CAS condition from the currently stored `(ObjectInfo, ObjectMeta)`.
    pub(crate) fn resolve_write(
        &self,
        current: Option<(&ObjectInfo, &ObjectMeta)>,
    ) -> S3Result<StorageCondition> {
        self.0
            .resolve_write(current.map(|(info, meta)| (info.version, meta.etag.as_str())))
            .map_err(map_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{CommittedObject, DatasetId, OperationId, PreparedReceipt};
    use s3s::S3ErrorCode;
    use std::time::UNIX_EPOCH;

    fn sample_object() -> (ObjectInfo, ObjectMeta) {
        let meta = ObjectMeta {
            version: contracts::object_meta::S3_METADATA_VERSION,
            etag: "abc123".into(),
            content_type: "text/plain".into(),
            content_encoding: None,
            metadata: Default::default(),
            modified: 100,
            sse_kms: None,
            checksums: Default::default(),
        };
        let info = ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: DatasetId(1),
                key: "k".into(),
                generation: 1,
                receipt: PreparedReceipt {
                    dataset_id: DatasetId(1),
                    operation_id: OperationId(1),
                    content_hash: model::ChunkId([7; 32]),
                    logical_bytes: 5,
                },
            },
            contracts::object_meta::encode(&meta).unwrap(),
        )
        .unwrap();
        (info, meta)
    }

    #[test]
    fn parse_rejects_unsupported_date_preconditions() {
        let ts = Timestamp::from(UNIX_EPOCH + std::time::Duration::from_secs(10));
        assert_eq!(
            ObjectCondition::parse(None, None, Some(ts.clone()), None)
                .unwrap_err()
                .code(),
            &S3ErrorCode::NotImplemented
        );
        assert_eq!(
            ObjectCondition::parse(None, None, None, Some(ts))
                .unwrap_err()
                .code(),
            &S3ErrorCode::NotImplemented
        );
    }

    #[test]
    fn read_source_and_write_evaluation_are_consistent() {
        let (info, meta) = sample_object();
        let match_ok = ObjectCondition::from_etags(
            Some(ETagCondition::ETag(ETag::Strong("abc123".into()))),
            None,
        );
        assert!(match_ok.evaluate_read(&meta.etag).is_ok());
        assert!(match_ok.evaluate_source(&meta.etag).is_ok());
        assert_eq!(
            match_ok.resolve_write(Some((&info, &meta))).unwrap(),
            StorageCondition::Version(info.version)
        );
        assert_eq!(
            match_ok.resolve_write(None).unwrap_err().code(),
            &S3ErrorCode::PreconditionFailed
        );

        let none_match_hit = ObjectCondition::from_etags(
            None,
            Some(ETagCondition::ETag(ETag::Strong("abc123".into()))),
        );
        assert_eq!(
            none_match_hit.evaluate_read(&meta.etag).unwrap_err().code(),
            &S3ErrorCode::NotModified
        );
        assert_eq!(
            none_match_hit
                .evaluate_source(&meta.etag)
                .unwrap_err()
                .code(),
            &S3ErrorCode::PreconditionFailed
        );
        assert_eq!(
            none_match_hit
                .resolve_write(Some((&info, &meta)))
                .unwrap_err()
                .code(),
            &S3ErrorCode::PreconditionFailed
        );
        assert_eq!(
            none_match_hit.resolve_write(None).unwrap(),
            StorageCondition::Missing
        );
    }
}
