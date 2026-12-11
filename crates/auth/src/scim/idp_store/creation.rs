//! Named SCIM directory record creation and ordered uniqueness/quota checks.

use super::{IdpDirectoryStore, IdpGroupRow, IdpUserRow, absent_condition};
use crate::scim::types::{ScimGroupRecord, ScimUserRecord};
use model::{Error, Result};

impl IdpDirectoryStore {
    /// Create unless the userName already exists (`Ok(None)`).
    ///
    /// `build` runs after the duplicate check and before the quota check so
    /// duplicate `userName` (409) precedes optional-field validation (400),
    /// which in turn precedes quota exhaustion (429).
    pub(in crate::scim) fn create_user(
        &self,
        user_name: &str,
        quota: u64,
        build: impl FnOnce() -> Result<ScimUserRecord>,
    ) -> Result<Option<ScimUserRecord>> {
        // Retain the directory listing bound even if the configured quota has been lowered.
        create_record(
            self.list_users(4096)?,
            |u| u.user_name == user_name,
            quota,
            build,
            |user| {
                self.put_user_row(
                    &IdpUserRow::from_scim(user, None),
                    None,
                    Some(absent_condition()),
                )
            },
        )
    }

    /// Create unless the displayName already exists (`Ok(false)`).
    pub(in crate::scim) fn create_group(
        &self,
        group: &ScimGroupRecord,
        quota: u64,
    ) -> Result<bool> {
        create_record(
            self.list_groups(512)?,
            |g| g.display_name == group.display_name,
            quota,
            || Ok(()),
            |()| {
                let row = IdpGroupRow::from_scim(group, None);
                self.put_group_row(&group.id, &row, Some(absent_condition()))
            },
        )
        .map(|created| created.is_some())
    }
}

/// A single listing supplies duplicate and quota checks in order:
/// duplicate (`Ok(None)`) -> build/validate record -> quota -> write (`Ok(Some(record))`).
fn create_record<T, R>(
    current: Vec<T>,
    duplicate: impl FnMut(&T) -> bool,
    quota: u64,
    build: impl FnOnce() -> Result<R>,
    write: impl FnOnce(&R) -> Result<()>,
) -> Result<Option<R>> {
    if current.iter().any(duplicate) {
        return Ok(None);
    }
    let record = build()?;
    if current.len() as u64 >= quota {
        return Err(Error::resource_exhausted("authority record quota reached"));
    }
    write(&record)?;
    Ok(Some(record))
}
