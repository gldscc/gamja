//! Single Source of Truth for S3 conditional precondition parsing and evaluation
//! (`If-Match`, `If-None-Match`, `If-Modified-Since`, `If-Unmodified-Since`).

use contracts::object_meta::ObjectMeta;
use model::{ObjectCondition as StorageCondition, ObjectInfo};
use s3s::{
    S3Result,
    dto::{ETag, ETagCondition, Timestamp},
};

/// Canonical S3 conditional precondition specification across object and multipart operations.
#[derive(Clone, Debug, Default)]
pub(crate) struct ObjectCondition {
    pub(crate) if_match: Option<ETagCondition>,
    pub(crate) if_none_match: Option<ETagCondition>,
    pub(crate) if_modified_since: Option<Timestamp>,
    pub(crate) if_unmodified_since: Option<Timestamp>,
}

impl ObjectCondition {
    /// Construct from ETag-only preconditions (`PutObject`, `CopyObject` destination, `CompleteMultipartUpload`).
    pub(crate) fn from_etags(
        if_match: Option<ETagCondition>,
        if_none_match: Option<ETagCondition>,
    ) -> Self {
        Self {
            if_match,
            if_none_match,
            if_modified_since: None,
            if_unmodified_since: None,
        }
    }

    /// Construct and validate all four S3 conditional headers, rejecting unsupported date
    /// preconditions fail-closed with `501 NotImplemented`.
    pub(crate) fn parse(
        if_match: Option<ETagCondition>,
        if_none_match: Option<ETagCondition>,
        if_modified_since: Option<Timestamp>,
        if_unmodified_since: Option<Timestamp>,
    ) -> S3Result<Self> {
        if if_modified_since.is_some() || if_unmodified_since.is_some() {
            return Err(s3s::s3_error!(NotImplemented));
        }
        Ok(Self {
            if_match,
            if_none_match,
            if_modified_since,
            if_unmodified_since,
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.if_match.is_none()
            && self.if_none_match.is_none()
            && self.if_modified_since.is_none()
            && self.if_unmodified_since.is_none()
    }

    pub(crate) fn etag_matches(condition: &ETagCondition, etag: &ETag) -> bool {
        match condition {
            ETagCondition::Any => true,
            ETagCondition::ETag(expected) => expected.strong_cmp(etag),
        }
    }

    /// Evaluate read preconditions (`GetObject` / `HeadObject`):
    /// `If-Match` failure -> `412 PreconditionFailed`; `If-None-Match` match -> `304 NotModified`.
    pub(crate) fn evaluate_read(&self, etag: &str) -> S3Result<()> {
        let strong = ETag::Strong(etag.to_owned());
        if self
            .if_match
            .as_ref()
            .is_some_and(|c| !Self::etag_matches(c, &strong))
        {
            return Err(s3s::s3_error!(PreconditionFailed));
        }
        if self
            .if_none_match
            .as_ref()
            .is_some_and(|c| Self::etag_matches(c, &strong))
        {
            return Err(s3s::s3_error!(NotModified));
        }
        Ok(())
    }

    /// Evaluate copy-source preconditions (`CopyObject` / `UploadPartCopy`):
    /// any mismatch or `If-None-Match` hit -> `412 PreconditionFailed`.
    pub(crate) fn evaluate_source(&self, etag: &str) -> S3Result<()> {
        let strong = ETag::Strong(etag.to_owned());
        if self
            .if_match
            .as_ref()
            .is_some_and(|c| !Self::etag_matches(c, &strong))
            || self
                .if_none_match
                .as_ref()
                .is_some_and(|c| Self::etag_matches(c, &strong))
        {
            return Err(s3s::s3_error!(PreconditionFailed));
        }
        Ok(())
    }

    /// Resolve a target write CAS condition from the currently stored `(ObjectInfo, ObjectMeta)`.
    pub(crate) fn resolve_write(
        &self,
        current: Option<(&ObjectInfo, &ObjectMeta)>,
    ) -> S3Result<StorageCondition> {
        if self.is_empty() {
            return Ok(StorageCondition::Any);
        }
        match current {
            Some((object, meta)) => {
                self.evaluate_source(&meta.etag)?;
                Ok(StorageCondition::Version(object.version))
            }
            None => {
                if self.if_match.is_some() {
                    Err(s3s::s3_error!(PreconditionFailed))
                } else {
                    Ok(StorageCondition::Missing)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{CommittedObject, DatasetId, OperationId, PreparedReceipt};
    use s3s::S3ErrorCode;

    fn sample_object() -> (ObjectInfo, ObjectMeta) {
        let meta = ObjectMeta {
            version: contracts::object_meta::S3_METADATA_VERSION,
            etag: "abc123".into(),
            content_type: "text/plain".into(),
            content_encoding: None,
            metadata: Default::default(),
            modified: 100,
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
        let ts = Timestamp::from(std::time::UNIX_EPOCH + std::time::Duration::from_secs(10));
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
