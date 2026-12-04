//! Native S3 publication and bounded recovery projection.
pub mod approval;
mod entry;

use model::{Error, ObjectCondition, ObjectInfo, Result};

/// Binary magic tag identifying Native S3 publication records in the approval journal.
pub(crate) const OBJ2_MAGIC: &[u8] = model::binary::Magic::PoolObjectJournal.as_bytes();

pub(crate) fn check_condition(
    condition: ObjectCondition,
    current: Option<&ObjectInfo>,
) -> Result<()> {
    match condition {
        ObjectCondition::Missing if current.is_some() => {
            return Err(Error::Conflict("object exists".into()));
        }
        ObjectCondition::Version(version)
            if current.is_none_or(|current| current.version != version) =>
        {
            return Err(Error::Conflict("object version changed".into()));
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn validate_key(key: &str) -> Result<()> {
    contracts::validation::validate_object_key_len(key)
}
