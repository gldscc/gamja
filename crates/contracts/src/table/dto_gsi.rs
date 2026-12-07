//! Routed GSI projection batch DTOs (`ApplyGsiBatchReq` / `GsiMutation`).

use super::{
    item::{Item, KeyScalar, MAX_ITEM_BYTES, TableKey, validate_item_with_limit},
    schema::{PartitionId, TableId, validate_dynamo_identifier},
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Maximum GSI mutations accepted in a single routed `ApplyGsiBatchReq`.
pub const MAX_GSI_MUTATIONS_PER_BATCH: usize = 2048;

/// One idempotent GSI entry mutation routed to the partition owning `gsi_partition_index`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum GsiMutation {
    Put {
        index_name: String,
        gsi_pk: KeyScalar,
        gsi_sk: Option<KeyScalar>,
        base_key: TableKey,
        projected_item: Item,
    },
    Delete {
        index_name: String,
        gsi_pk: KeyScalar,
        gsi_sk: Option<KeyScalar>,
        base_key: TableKey,
    },
}

impl GsiMutation {
    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        let (index_name, gsi_pk, gsi_sk, base_key, item) = match self {
            Self::Put {
                index_name,
                gsi_pk,
                gsi_sk,
                base_key,
                projected_item,
            } => (
                index_name,
                gsi_pk,
                gsi_sk.as_ref(),
                base_key,
                Some(projected_item),
            ),
            Self::Delete {
                index_name,
                gsi_pk,
                gsi_sk,
                base_key,
            } => (index_name, gsi_pk, gsi_sk.as_ref(), base_key, None),
        };
        validate_dynamo_identifier(
            index_name,
            "GSI index name must be 3..=255 ASCII [a-zA-Z0-9_.-]",
        )?;
        gsi_pk.validate()?;
        if let Some(sk) = gsi_sk {
            sk.validate()?;
        }
        base_key.validate()?;
        if let Some(projected) = item {
            validate_item_with_limit(projected, max_item_bytes)?;
        }
        Ok(())
    }
}

/// Routed batch of GSI index mutations targeting a single owning partition.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ApplyGsiBatchReq {
    pub table_id: TableId,
    pub partition_id: PartitionId,
    pub mutations: Vec<GsiMutation>,
}

impl ApplyGsiBatchReq {
    pub fn validate(&self) -> Result<()> {
        self.validate_with_limit(MAX_ITEM_BYTES)
    }

    pub fn validate_with_limit(&self, max_item_bytes: usize) -> Result<()> {
        self.table_id.validate()?;
        self.partition_id.validate()?;
        if self.mutations.is_empty() || self.mutations.len() > MAX_GSI_MUTATIONS_PER_BATCH {
            return Err(Error::InvalidArgument(
                "apply_gsi_batch mutations must be within 1..=2048".into(),
            ));
        }
        for m in &self.mutations {
            m.validate_with_limit(max_item_bytes)?;
        }
        Ok(())
    }
}
