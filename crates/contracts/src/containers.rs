//! Container lifecycle values; implementations own their transactions and admission.
use model::{DatasetId, Result};
use serde::{Deserialize, Serialize};
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Bucket,
    Share,
}
impl Kind {
    pub fn prefix(self) -> &'static str {
        match self {
            Self::Bucket => "bucket",
            Self::Share => "share",
        }
    }
}
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Container {
    pub kind: Kind,
    pub name: String,
    pub id: String,
    pub dataset: u64,
    pub revision: u64,
    pub slot: u32,
    pub read_only: bool,
    /// Optional creation token persisted with the container to bind external ownership records to
    /// the exact creation reservation that published this catalog instance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_token: Option<String>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    pub kind: Kind,
    pub name: String,
    #[serde(default)]
    pub read_only: bool,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode: Option<u32>,
    #[serde(default)]
    pub creation_token: Option<String>,
}
/// Control and admission directory for buckets and file shares.
///
/// Implementations own lifecycle transactions, active-container bounds, and per-dataset
/// lease tracking. Callers hold the guard returned by [`Directory::enter`] until request
/// completion so closing or deleted containers reject new work cleanly, and lookups for
/// missing containers return [`model::Error::NotFound`].
pub trait Directory: Send + Sync {
    /// Bounded by the service's fixed active-container limit.
    fn containers(&self, kind: Kind) -> Result<Vec<Container>>;
    fn create(&self, request: Create) -> Result<Container>;
    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()>;
    /// Hold through request completion; implementations must reject closing resources.
    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>>;
    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.containers(Kind::Bucket)?
            .into_iter()
            .find(|c| c.name == name)
            .map(|c| DatasetId(c.dataset))
            .ok_or(model::Error::NotFound)
    }
}

/// Lifecycle admission queries protocol-owned indexes through this port, never protocol records.
pub trait UploadActivity: Send + Sync {
    fn has_pending(&self, dataset: DatasetId) -> Result<bool>;
}
