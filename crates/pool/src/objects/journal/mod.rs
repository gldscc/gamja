//! Native S3 publication and bounded recovery projection.
pub mod approval;
mod entry;

use model::{Error, ObjectCondition, ObjectInfo, Result};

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
    if key.is_empty() || key.len() > 4096 {
        return Err(Error::InvalidArgument(
            "key must contain 1..=4096 UTF-8 bytes",
        ));
    }
    Ok(())
}
