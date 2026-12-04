//! Zero-copy data branching, time-travel (`as_of`), diff, and atomic merge contracts.
//!
//! Pure POD domain types, validation bounds, and the synchronous [`BranchPort`] trait.

use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

/// Reserved canonical name for the default trunk branch.
pub const MAIN_BRANCH: &str = "main";

/// State namespace registered on `gamja-agent` exposing the live `pool::BranchStore`.
pub const BRANCH_STATE_NS: &str = "__gamja_branch";

/// State key literals and prefixes used over [`BRANCH_STATE_NS`].
pub const BRANCH_KEY_LIST: &str = "list";
pub const BRANCH_KEY_LIST_PREFIX: &str = "list:";
pub const BRANCH_KEY_GET_PREFIX: &str = "get/";
pub const BRANCH_KEY_RESOLVE_AS_OF_PREFIX: &str = "resolve_as_of:";
pub const BRANCH_KEY_CREATE_PREFIX: &str = "create:";
pub const BRANCH_KEY_DIFF_PREFIX: &str = "diff:";
pub const BRANCH_KEY_MERGE_PREFIX: &str = "merge:";
pub const BRANCH_KEY_DELETE_PREFIX: &str = "delete:";
pub const BRANCH_KEY_DELETE_ID_PREFIX: &str = "delete/";
pub const BRANCH_KEY_BLOCK_VOLUMES_LIST: &str = "block/volumes/list";
pub const BRANCH_KEY_BLOCK_VOLUME_GET_PREFIX: &str = "block/volumes/get/";
pub const BRANCH_KEY_BLOCK_SNAPSHOT_CREATE_PREFIX: &str = "block/snapshot/create:";
pub const BRANCH_KEY_BLOCK_SNAPSHOT_RESTORE_PREFIX: &str = "block/snapshot/restore:";

/// Envelope sentinel prefix used to carry `(branch_name, as_of_ms)` across `ObjectService`.
pub const BRANCH_ENVELOPE_PREFIX: &str = "\x1ebr\x1e";

/// Self-describing magic tag for receipt-backed branch overlay values.
pub const BRANCH_RECEIPT_MAGIC: &[u8] = model::binary::Magic::BranchReceipt.as_bytes();

/// Maximum byte length of a validated [`BranchId`].
pub const MAX_BRANCH_ID_BYTES: usize = crate::validation::MAX_BRANCH_ID_BYTES;

/// Maximum byte length of a [`BranchScope`] target identifier.
pub const MAX_BRANCH_SCOPE_BYTES: usize = 256;

/// Maximum number of entries returned by a single `diff_branches` page.
pub const MAX_BRANCH_DIFF_LIMIT: usize = 4096;

/// Validated branch identifier (`1..=128` ASCII `[a-zA-Z0-9._/-]`).
///
/// Rejects leading/trailing `/`, empty path segments (`//`), `.` / `..` segments,
/// and non-ASCII or control characters.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BranchId(String);

impl BranchId {
    /// Construct the reserved `"main"` branch identifier.
    pub fn main() -> Self {
        Self(MAIN_BRANCH.to_owned())
    }

    /// Parse and validate a branch identifier string.
    pub fn parse(input: impl AsRef<str>) -> Result<Self> {
        let s = input.as_ref();
        Self::validate_str(s)?;
        Ok(Self(s.to_owned()))
    }

    /// Validate a candidate branch identifier without allocating.
    pub fn validate_str(s: &str) -> Result<()> {
        crate::validation::validate_branch_id(s)
    }

    /// Borrow the raw branch identifier string.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrow the raw UTF-8 bytes of this branch identifier.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Returns `true` if this identifier names the reserved `"main"` branch.
    pub fn is_main(&self) -> bool {
        self.0 == MAIN_BRANCH
    }
}

impl Default for BranchId {
    fn default() -> Self {
        Self::main()
    }
}

impl AsRef<str> for BranchId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for BranchId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for BranchId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        Self::parse(s)
    }
}

impl TryFrom<String> for BranchId {
    type Error = Error;

    fn try_from(value: String) -> Result<Self> {
        Self::validate_str(&value)?;
        Ok(Self(value))
    }
}

impl From<BranchId> for String {
    fn from(value: BranchId) -> Self {
        value.0
    }
}

/// Logical data domain owned by a branch.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum BranchScope {
    Bucket(String),
    Table(String),
    Volume(String),
    Namespace(String),
}

impl BranchScope {
    /// Validate scope identifier bounds (`1..=256` non-control UTF-8 bytes).
    pub fn validate(&self) -> Result<()> {
        let target = self.target();
        if target.is_empty()
            || target.len() > MAX_BRANCH_SCOPE_BYTES
            || target.chars().any(char::is_control)
        {
            return Err(Error::InvalidArgument(
                "branch scope target must be 1..=256 non-control UTF-8 bytes".into(),
            ));
        }
        Ok(())
    }

    /// Canonical lowercase kind tag.
    pub const fn kind_str(&self) -> &'static str {
        match self {
            Self::Bucket(_) => "bucket",
            Self::Table(_) => "table",
            Self::Volume(_) => "volume",
            Self::Namespace(_) => "namespace",
        }
    }

    /// Borrow the scope target name.
    pub fn target(&self) -> &str {
        match self {
            Self::Bucket(s) | Self::Table(s) | Self::Volume(s) | Self::Namespace(s) => s,
        }
    }
}

/// Point-in-time read or branch-origin selector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum AsOfPoint {
    #[default]
    Latest,
    Generation(u64),
    TimestampMs(u64),
}

impl AsOfPoint {
    /// Returns `true` when this selector targets the live latest head.
    pub const fn is_latest(self) -> bool {
        matches!(self, Self::Latest)
    }

    /// Validate point-in-time bounds.
    pub fn validate(self) -> Result<()> {
        Ok(())
    }
}

/// Optional `branch_name` and `as_of_ms` selector embeddable in table/object/block DTOs.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchSelector {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_ms: Option<u64>,
}

impl BranchSelector {
    /// Validate optional `branch_name` if present.
    pub fn validate(&self) -> Result<()> {
        if let Some(name) = &self.branch_name {
            BranchId::validate_str(name)?;
        }
        Ok(())
    }

    /// Parse the optional `branch_name` into a validated [`BranchId`].
    pub fn branch_id(&self) -> Result<Option<BranchId>> {
        self.branch_name.as_deref().map(BranchId::parse).transpose()
    }

    /// Convert `as_of_ms` into an [`AsOfPoint`].
    pub const fn as_of_point(&self) -> AsOfPoint {
        match self.as_of_ms {
            Some(ts) => AsOfPoint::TimestampMs(ts),
            None => AsOfPoint::Latest,
        }
    }

    /// Returns `true` when the request targets the live `"main"` fast path.
    pub fn is_main_latest(&self) -> bool {
        self.as_of_ms.is_none()
            && self
                .branch_name
                .as_deref()
                .is_none_or(|name| name == MAIN_BRANCH)
    }
}

/// Lifecycle state of a branch record in the branch catalog.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchStatus {
    #[default]
    Active,
    Merged,
    Deleted,
}

impl BranchStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Merged => "merged",
            Self::Deleted => "deleted",
        }
    }
}

impl fmt::Display for BranchStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Durable metadata record describing one zero-copy COW branch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BranchRef {
    pub branch_id: BranchId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_branch: Option<BranchId>,
    pub scope: BranchScope,
    pub base_generation: u64,
    pub base_timestamp_ms: u64,
    pub created_at_ms: u64,
    pub overlay_key_count: u64,
    pub status: BranchStatus,
}

/// Classification of a key-level difference between two branches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BranchDiffKind {
    Added,
    Modified,
    Deleted,
}

/// Single key-level delta entry returned by [`BranchPort::diff_branches`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BranchDiffEntry {
    pub key_hex: String,
    pub kind: BranchDiffKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_size: Option<u64>,
}

/// Conflict-handling policy applied by [`BranchPort::merge_branch`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeStrategy {
    FastForward,
    SourceWins,
    #[default]
    FailOnConflict,
}

/// Structured conflict entry emitted when `FailOnConflict` detects concurrent overlay changes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeConflict {
    pub key_hex: String,
    pub source_kind: BranchDiffKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_size: Option<u64>,
    pub reason: String,
}

/// Outcome summary of a [`BranchPort::merge_branch`] invocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeReport {
    pub source_branch: BranchId,
    pub target_branch: BranchId,
    pub strategy: MergeStrategy,
    pub merged_keys: u64,
    pub deleted_keys: u64,
    pub overwritten_keys: u64,
    #[serde(default)]
    pub conflicts: Vec<MergeConflict>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub committed_generation: Option<u64>,
    pub merged_at_ms: u64,
}

/// Request to create a zero-copy COW branch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateBranchReq {
    pub branch_id: BranchId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_branch: Option<BranchId>,
    pub scope: BranchScope,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of: Option<AsOfPoint>,
}

impl CreateBranchReq {
    pub fn validate(&self) -> Result<()> {
        if self.branch_id.is_main() {
            return Err(Error::InvalidArgument(
                "cannot create reserved 'main' branch".into(),
            ));
        }
        if let Some(parent) = &self.parent_branch
            && parent == &self.branch_id
        {
            return Err(Error::InvalidArgument(
                "branch parent_branch cannot equal branch_id".into(),
            ));
        }
        self.scope.validate()?;
        if let Some(as_of) = self.as_of {
            as_of.validate()?;
        }
        Ok(())
    }
}

/// Request to compute `O(|delta|)` key differences between `source_branch` and `target_branch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiffBranchReq {
    pub source_branch: BranchId,
    pub target_branch: BranchId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

impl DiffBranchReq {
    pub fn validate(&self) -> Result<()> {
        if let Some(prefix_hex) = &self.prefix_hex
            && (!prefix_hex.len().is_multiple_of(2)
                || prefix_hex.len() > 4096
                || !prefix_hex.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(Error::InvalidArgument(
                "diff prefix_hex must be even-length hex <= 4096 chars".into(),
            ));
        }
        if let Some(limit) = self.limit
            && (limit == 0 || limit > MAX_BRANCH_DIFF_LIMIT)
        {
            return Err(Error::InvalidArgument(
                "diff limit must be within 1..=4096".into(),
            ));
        }
        Ok(())
    }
}

/// Request to atomically merge `source_branch` into `target_branch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MergeBranchReq {
    pub source_branch: BranchId,
    pub target_branch: BranchId,
    pub strategy: MergeStrategy,
}

impl MergeBranchReq {
    pub fn validate(&self) -> Result<()> {
        if self.source_branch.is_main() {
            return Err(Error::InvalidArgument(
                "source_branch cannot be reserved 'main'".into(),
            ));
        }
        if self.source_branch == self.target_branch {
            return Err(Error::InvalidArgument(
                "source_branch and target_branch must differ".into(),
            ));
        }
        Ok(())
    }
}

/// Request to delete a branch and release its GC pins and overlay keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteBranchReq {
    pub branch_id: BranchId,
}

impl DeleteBranchReq {
    pub fn validate(&self) -> Result<()> {
        if self.branch_id.is_main() {
            return Err(Error::InvalidArgument(
                "cannot delete reserved 'main' branch".into(),
            ));
        }
        Ok(())
    }
}

/// Synchronous local/control-plane port for zero-copy COW branching and time-travel resolution.
pub trait BranchPort: Send + Sync {
    fn create_branch(&self, req: &CreateBranchReq) -> Result<BranchRef>;
    fn get_branch(&self, branch_id: &BranchId) -> Result<BranchRef>;
    fn list_branches(&self, scope: Option<&BranchScope>) -> Result<Vec<BranchRef>>;
    fn delete_branch(&self, req: &DeleteBranchReq) -> Result<()>;
    fn diff_branches(&self, req: &DiffBranchReq) -> Result<Vec<BranchDiffEntry>>;
    fn merge_branch(&self, req: &MergeBranchReq) -> Result<MergeReport>;
    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_id_validation_and_selector_roundtrip() -> Result<()> {
        assert!(BranchId::main().as_str() == MAIN_BRANCH && BranchId::main().is_main());
        assert!(
            BranchId::parse("feature/exp-1.v2_a").is_ok()
                && !BranchId::parse("feature/exp-1")?.is_main()
        );
        let over = "a".repeat(MAX_BRANCH_ID_BYTES + 1);
        for bad in [
            "",
            "/leading",
            "trailing/",
            "double//slash",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "bad space",
            "bad$char",
            over.as_str(),
        ] {
            assert!(BranchId::parse(bad).is_err());
        }
        assert!(BranchId::parse("a".repeat(MAX_BRANCH_ID_BYTES)).is_ok());

        let sel = BranchSelector::default();
        assert!(sel.is_main_latest() && sel.as_of_point() == AsOfPoint::Latest);
        let dec: BranchSelector =
            serde_json::from_str(r#"{"branch_name":"dev/test","as_of_ms":1700000000000}"#).unwrap();
        dec.validate()?;
        assert_eq!(
            (
                dec.branch_id()?.unwrap().as_str(),
                dec.as_of_point(),
                dec.is_main_latest()
            ),
            ("dev/test", AsOfPoint::TimestampMs(1_700_000_000_000), false)
        );
        assert!(
            serde_json::from_str::<BranchSelector>("{}")
                .unwrap()
                .is_main_latest()
        );

        let req = CreateBranchReq {
            branch_id: BranchId::parse("exp-1")?,
            parent_branch: None,
            scope: BranchScope::Table("orders".into()),
            as_of: Some(AsOfPoint::Generation(42)),
        };
        req.validate()?;
        assert_eq!(
            serde_json::from_str::<CreateBranchReq>(&serde_json::to_string(&req).unwrap()).unwrap(),
            req
        );
        Ok(())
    }
}
