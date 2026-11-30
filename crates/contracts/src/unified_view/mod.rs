#![forbid(unsafe_code)]
//! Cross-protocol zero-copy unified view (projection) contracts.
//!
//! Pure POD domain types, ACL/RBAC enforcement, validation bounds, and the
//! synchronous [`ProjectionPort`] trait shared across `pool::projection`,
//! `nfs`, `registry`, `gamja-controller`, and `gamja-console`.

pub mod files_adapter;
mod port;

pub use files_adapter::ProjectedFilesAdapter;
pub use port::{
    CreateProjectionReq, DeleteProjectionReq, MAX_PROJECTION_PATH_BYTES, ProjectedDirPage,
    ProjectedInode, ProjectedInodeKind, ProjectionActor, ProjectionPort, ProjectionRef,
    normalize_relative_path, validate_entry_name, validate_export_path,
};

use crate::branch::BranchId;
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, fmt, str::FromStr};

/// Maximum byte length of a validated [`ProjectionId`].
pub const MAX_PROJECTION_ID_BYTES: usize = 128;

/// Maximum entries accepted in a single [`MountProjectionSpec`].
pub const MAX_PROJECTION_MOUNT_ENTRIES: usize = 16_384;

/// Maximum principals or role names in a single [`ProjectionRbacScope`] list.
pub const MAX_PROJECTION_RBAC_ENTRIES: usize = 256;

/// Encoded byte length of a canonical [`PreparedReceipt`] (`8 + 16 + 32 + 8`).
pub const ENCODED_RECEIPT_BYTES: usize = 64;

/// Encoded byte length of a canonical [`PreparedReceipt`] plus an `8`-byte sub-receipt offset.
pub const ENCODED_RECEIPT_SPAN_BYTES: usize = 72;

/// Validated projection identifier (`1..=128` ASCII `[a-zA-Z0-9._-]`, excluding `.` and `..`).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ProjectionId(String);

impl ProjectionId {
    /// Parse and validate a projection identifier string.
    pub fn parse(input: impl AsRef<str>) -> Result<Self> {
        let s = input.as_ref();
        Self::validate_str(s)?;
        Ok(Self(s.to_owned()))
    }

    /// Validate a candidate projection identifier without allocating.
    pub fn validate_str(s: &str) -> Result<()> {
        if s.is_empty()
            || s.len() > MAX_PROJECTION_ID_BYTES
            || s == "."
            || s == ".."
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(Error::InvalidArgument(
                "projection_id must be 1..=128 ASCII [a-zA-Z0-9._-] bytes",
            ));
        }
        Ok(())
    }

    /// Borrow the raw projection identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrow the raw UTF-8 bytes of this projection identifier.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl AsRef<str> for ProjectionId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProjectionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ProjectionId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl TryFrom<String> for ProjectionId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::validate_str(&value)?;
        Ok(Self(value))
    }
}

impl From<ProjectionId> for String {
    fn from(value: ProjectionId) -> Self {
        value.0
    }
}

/// Source data domain projected into the unified POSIX namespace.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProjectionSource {
    S3Bucket {
        bucket: String,
        prefix: String,
    },
    OciRepositoryTag {
        repository: String,
        reference: String,
    },
}

impl ProjectionSource {
    /// Validate source bucket/prefix or repository/tag bounds.
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::S3Bucket { bucket, prefix } => {
                if bucket.is_empty()
                    || bucket.len() > 256
                    || bucket.contains('/')
                    || bucket.chars().any(char::is_control)
                {
                    return Err(Error::InvalidArgument("invalid S3 projection bucket name"));
                }
                if prefix.len() > MAX_PROJECTION_PATH_BYTES
                    || prefix.chars().any(char::is_control)
                    || prefix.split('/').any(|seg| seg == "..")
                {
                    return Err(Error::InvalidArgument("invalid S3 projection prefix"));
                }
            }
            Self::OciRepositoryTag {
                repository,
                reference,
            } => {
                if repository.is_empty()
                    || repository.len() > 256
                    || repository.chars().any(char::is_control)
                    || repository.split('/').any(|seg| seg == "." || seg == "..")
                    || reference.is_empty()
                    || reference.len() > 256
                    || reference.chars().any(char::is_control)
                {
                    return Err(Error::InvalidArgument(
                        "invalid OCI projection repository or reference",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Canonical lowercase source kind tag.
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::S3Bucket { .. } => "s3_bucket",
            Self::OciRepositoryTag { .. } => "oci_repository_tag",
        }
    }
}

/// Write/isolation policy for a projected POSIX mount.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProjectionMode {
    #[default]
    ReadOnly,
    CowBranchOverlay {
        branch_id: BranchId,
    },
}

impl ProjectionMode {
    /// Validate mode constraints (COW overlay must target a non-main branch).
    pub fn validate(&self) -> Result<()> {
        if let Self::CowBranchOverlay { branch_id } = self
            && branch_id.is_main()
        {
            return Err(Error::InvalidArgument(
                "cow_branch_overlay cannot target reserved 'main' branch",
            ));
        }
        Ok(())
    }

    /// Returns `true` when this projection strictly forbids all POSIX mutations.
    pub const fn is_read_only(&self) -> bool {
        matches!(self, Self::ReadOnly)
    }
}

/// Source bucket/repository ACLs preserved across NFS/POSIX projections.
///
/// Enforces fail-closed authorization against privilege escalation:
/// - Empty/control/wildcard identities are rejected.
/// - Non-owners listed in `allowed_principals` or `allow_read_roles` gain read access only.
/// - Non-owners gain write access ONLY when `!read_only_for_non_owners` AND they hold a role
///   explicitly present in `allow_write_roles`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionRbacScope {
    pub owner_principal: String,
    #[serde(default)]
    pub allowed_principals: Vec<String>,
    #[serde(default)]
    pub allow_read_roles: Vec<String>,
    #[serde(default)]
    pub allow_write_roles: Vec<String>,
    #[serde(default)]
    pub read_only_for_non_owners: bool,
}

impl ProjectionRbacScope {
    /// Validate ACL principal and role bounds (rejecting wildcards and control bytes).
    pub fn validate(&self) -> Result<()> {
        validate_principal_token(&self.owner_principal, "invalid rbac owner_principal")?;
        for (list, msg) in [
            (&self.allowed_principals, "invalid rbac allowed_principals"),
            (&self.allow_read_roles, "invalid rbac allow_read_roles"),
            (&self.allow_write_roles, "invalid rbac allow_write_roles"),
        ] {
            if list.len() > MAX_PROJECTION_RBAC_ENTRIES {
                return Err(Error::InvalidArgument(msg));
            }
            for item in list {
                validate_principal_token(item, msg)?;
            }
        }
        Ok(())
    }

    /// Fail-closed authorization check for a caller `principal` and `roles`.
    pub fn authorize<S: AsRef<str>>(
        &self,
        principal: &str,
        roles: &[S],
        is_write: bool,
    ) -> Result<()> {
        if validate_principal_token(principal, "unauthorized").is_err() {
            return Err(Error::Unauthorized);
        }
        if principal == self.owner_principal {
            return Ok(());
        }
        if is_write {
            if !self.read_only_for_non_owners && has_matching_role(roles, &self.allow_write_roles) {
                return Ok(());
            }
            return Err(Error::Unauthorized);
        }
        if self.allowed_principals.iter().any(|p| p == principal)
            || has_matching_role(roles, &self.allow_read_roles)
            || has_matching_role(roles, &self.allow_write_roles)
        {
            return Ok(());
        }
        Err(Error::Unauthorized)
    }
}

fn has_matching_role<S: AsRef<str>>(caller_roles: &[S], allowed_roles: &[String]) -> bool {
    caller_roles.iter().any(|role| {
        let r = role.as_ref();
        !r.is_empty() && r != "*" && allowed_roles.iter().any(|allowed| allowed == r)
    })
}

fn validate_principal_token(token: &str, msg: &'static str) -> Result<()> {
    if token.is_empty() || token == "*" || token.len() > 256 || token.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument(msg));
    }
    Ok(())
}

/// Encode a [`PreparedReceipt`] into canonical 64-byte wire format.
pub fn encode_receipt_bytes(receipt: &PreparedReceipt) -> Vec<u8> {
    let mut out = Vec::with_capacity(ENCODED_RECEIPT_BYTES);
    out.extend_from_slice(&receipt.dataset_id.0.to_be_bytes());
    out.extend_from_slice(&receipt.operation_id.0.to_be_bytes());
    out.extend_from_slice(&receipt.content_hash.0);
    out.extend_from_slice(&receipt.logical_bytes.to_be_bytes());
    out
}

/// Encode a [`PreparedReceipt`] plus a sub-receipt `receipt_offset` (`64` bytes when `0`, `72` otherwise).
pub fn encode_receipt_span_bytes(receipt: &PreparedReceipt, receipt_offset: u64) -> Vec<u8> {
    let mut out = encode_receipt_bytes(receipt);
    if receipt_offset != 0 {
        out.extend_from_slice(&receipt_offset.to_be_bytes());
    }
    out
}

/// Decode canonical `receipt_bytes` (`64` or `72` bytes) into `(PreparedReceipt, receipt_offset)`.
pub fn decode_receipt_bytes(bytes: &[u8]) -> Result<(PreparedReceipt, u64)> {
    if bytes.len() != ENCODED_RECEIPT_BYTES && bytes.len() != ENCODED_RECEIPT_SPAN_BYTES {
        return Err(Error::InvalidArgument(
            "receipt_bytes must be 64 or 72 bytes",
        ));
    }
    let dataset_id = DatasetId(model::binary::read_u64_be(&bytes[..8])?);
    let operation_id = OperationId(model::binary::read_u128_be(&bytes[8..24])?);
    let content_hash = ChunkId(model::binary::read_bytes::<32>(&bytes[24..56])?);
    let logical_bytes = model::binary::read_u64_be(&bytes[56..64])?;
    let receipt_offset = if bytes.len() == ENCODED_RECEIPT_SPAN_BYTES {
        model::binary::read_u64_be(&bytes[64..72])?
    } else {
        0
    };
    Ok((
        PreparedReceipt {
            dataset_id,
            operation_id,
            content_hash,
            logical_bytes,
        },
        receipt_offset,
    ))
}

/// Single contiguous chunk/receipt span inside a projected virtual file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectedChunkSpan {
    pub logical_offset: u64,
    pub length: u64,
    pub chunk_id: [u8; 32],
    pub receipt_bytes: Vec<u8>,
}

impl ProjectedChunkSpan {
    /// Construct a [`ProjectedChunkSpan`] directly from a [`PreparedReceipt`].
    pub fn from_receipt(logical_offset: u64, length: u64, receipt: &PreparedReceipt) -> Self {
        Self {
            logical_offset,
            length,
            chunk_id: receipt.content_hash.0,
            receipt_bytes: encode_receipt_bytes(receipt),
        }
    }

    /// Decode `(PreparedReceipt, receipt_offset)` and validate span bounds.
    pub fn decode_receipt(&self) -> Result<(PreparedReceipt, u64)> {
        let (receipt, receipt_offset) = decode_receipt_bytes(&self.receipt_bytes)?;
        let span_end = receipt_offset
            .checked_add(self.length)
            .ok_or(Error::InvalidArgument("projected span offset overflow"))?;
        if self.length == 0 || span_end > receipt.logical_bytes {
            return Err(Error::InvalidArgument(
                "projected chunk span exceeds receipt logical_bytes",
            ));
        }
        Ok((receipt, receipt_offset))
    }
}

/// Source S3 object or OCI layer/file entry projected into the POSIX tree with 0 copied bytes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectedSourceObject {
    pub logical_path: String,
    pub size_bytes: u64,
    #[serde(default)]
    pub chunks: Vec<ProjectedChunkSpan>,
}

impl ProjectedSourceObject {
    /// Normalize and validate `logical_path` and cumulative non-overlapping chunk spans.
    pub fn validate(&self) -> Result<Vec<String>> {
        let segments = normalize_relative_path(&self.logical_path)?;
        if self.size_bytes == 0 && !self.chunks.is_empty() {
            return Err(Error::InvalidArgument(
                "zero-byte projected object must have no chunk spans",
            ));
        }
        if self.size_bytes > 0 && self.chunks.is_empty() {
            return Err(Error::InvalidArgument(
                "non-empty projected object must provide chunk spans",
            ));
        }
        let mut cursor = 0u64;
        for span in &self.chunks {
            span.decode_receipt()?;
            if span.logical_offset != cursor {
                return Err(Error::InvalidArgument(
                    "projected chunk spans must be contiguous from offset 0",
                ));
            }
            cursor = cursor
                .checked_add(span.length)
                .ok_or(Error::InvalidArgument("projected object size overflow"))?;
        }
        if cursor != self.size_bytes {
            return Err(Error::InvalidArgument(
                "projected chunk spans sum does not match size_bytes",
            ));
        }
        Ok(segments)
    }
}

/// Descriptor specifying a zero-copy unified projection mount.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MountProjectionSpec {
    pub projection_id: ProjectionId,
    pub export_path: String,
    pub source: ProjectionSource,
    pub mode: ProjectionMode,
    pub rbac: ProjectionRbacScope,
    #[serde(default)]
    pub entries: Vec<ProjectedSourceObject>,
}

impl MountProjectionSpec {
    /// Validate mount spec, export path, RBAC scope, and unique normalized entry paths.
    pub fn validate(&self) -> Result<()> {
        validate_export_path(&self.export_path)?;
        self.source.validate()?;
        self.mode.validate()?;
        self.rbac.validate()?;
        if self.entries.len() > MAX_PROJECTION_MOUNT_ENTRIES {
            return Err(Error::InvalidArgument(
                "projection mount entries exceed maximum bound",
            ));
        }
        let mut file_paths = BTreeSet::new();
        let mut dir_prefixes = BTreeSet::new();
        for entry in &self.entries {
            let segments = entry.validate()?;
            if !file_paths.insert(segments.join("/")) {
                return Err(Error::InvalidArgument("duplicate projected logical_path"));
            }
            for end in 1..segments.len() {
                dir_prefixes.insert(segments[..end].join("/"));
            }
        }
        if file_paths.iter().any(|p| dir_prefixes.contains(p)) {
            return Err(Error::InvalidArgument(
                "projected file path collides with synthetic directory path",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn projection_id_and_path_validation() {
        assert!(ProjectionId::parse("proj-analytics_v1.0").is_ok());
        for bad in [
            "",
            ".",
            "..",
            "bad/slash",
            "bad space",
            &"x".repeat(MAX_PROJECTION_ID_BYTES + 1),
        ] {
            assert!(
                ProjectionId::parse(bad).is_err(),
                "expected err for {bad:?}"
            );
        }
        assert!(validate_export_path("/").is_ok());
        assert!(validate_export_path("/lake/parquet").is_ok());
        assert!(validate_export_path("relative").is_err());
        assert!(validate_export_path("/trailing/").is_err());
        assert!(validate_export_path("/a/../b").is_err());
        assert_eq!(
            normalize_relative_path("/a/b/c.parquet").unwrap(),
            vec!["a", "b", "c.parquet"]
        );
        assert!(normalize_relative_path("/a/../b").is_err());
    }

    #[test]
    fn rbac_fail_closed_against_privilege_escalation() {
        let scope = ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: vec!["bob".into()],
            allow_read_roles: vec!["reader".into()],
            allow_write_roles: vec!["writer".into()],
            read_only_for_non_owners: false,
        };
        scope.validate().unwrap();
        // Owner can read & write.
        assert!(scope.authorize("alice", &[] as &[&str], false).is_ok());
        assert!(scope.authorize("alice", &[] as &[&str], true).is_ok());
        // Allowed principal without write role can read, CANNOT write.
        assert!(scope.authorize("bob", &[] as &[&str], false).is_ok());
        assert!(matches!(
            scope.authorize("bob", &[] as &[&str], true),
            Err(Error::Unauthorized)
        ));
        // Read role cannot write.
        assert!(scope.authorize("carol", &["reader"], false).is_ok());
        assert!(matches!(
            scope.authorize("carol", &["reader"], true),
            Err(Error::Unauthorized)
        ));
        // Write role can read & write when read_only_for_non_owners is false.
        assert!(scope.authorize("dave", &["writer"], false).is_ok());
        assert!(scope.authorize("dave", &["writer"], true).is_ok());
        // Unknown principal & empty/wildcard rejected.
        assert!(matches!(
            scope.authorize("eve", &["guest"], false),
            Err(Error::Unauthorized)
        ));
        assert!(matches!(
            scope.authorize("*", &["writer"], true),
            Err(Error::Unauthorized)
        ));

        // read_only_for_non_owners blocks even write-role non-owners.
        let strict = ProjectionRbacScope {
            read_only_for_non_owners: true,
            ..scope
        };
        assert!(strict.authorize("alice", &[] as &[&str], true).is_ok());
        assert!(matches!(
            strict.authorize("dave", &["writer"], true),
            Err(Error::Unauthorized)
        ));
    }

    #[test]
    fn receipt_span_roundtrip_and_spec_validation() -> Result<()> {
        let receipt = PreparedReceipt {
            dataset_id: DatasetId(7),
            operation_id: OperationId(99),
            content_hash: ChunkId([0xAB; 32]),
            logical_bytes: 1024,
        };
        let span = ProjectedChunkSpan::from_receipt(0, 1024, &receipt);
        let (decoded, offset) = span.decode_receipt()?;
        assert_eq!(decoded, receipt);
        assert_eq!(offset, 0);

        let sub = ProjectedChunkSpan {
            logical_offset: 0,
            length: 512,
            chunk_id: receipt.content_hash.0,
            receipt_bytes: encode_receipt_span_bytes(&receipt, 256),
        };
        let (decoded_sub, sub_off) = sub.decode_receipt()?;
        assert_eq!(decoded_sub, receipt);
        assert_eq!(sub_off, 256);

        let spec = MountProjectionSpec {
            projection_id: ProjectionId::parse("s3-view-1")?,
            export_path: "/s3/bucket-a".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "bucket-a".into(),
                prefix: "dir/".into(),
            },
            mode: ProjectionMode::CowBranchOverlay {
                branch_id: BranchId::parse("exp-1")?,
            },
            rbac: ProjectionRbacScope {
                owner_principal: "alice".into(),
                allowed_principals: vec![],
                allow_read_roles: vec![],
                allow_write_roles: vec![],
                read_only_for_non_owners: true,
            },
            entries: vec![ProjectedSourceObject {
                logical_path: "dir/file.bin".into(),
                size_bytes: 1024,
                chunks: vec![span],
            }],
        };
        spec.validate()?;
        let req = CreateProjectionReq::from(spec);
        let json = serde_json::to_string(&req).map_err(|e| Error::Backend(Box::new(e)))?;
        let back: CreateProjectionReq =
            serde_json::from_str(&json).map_err(|e| Error::Backend(Box::new(e)))?;
        assert_eq!(back, req);
        Ok(())
    }
}
