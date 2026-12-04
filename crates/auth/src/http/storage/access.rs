use super::*;
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Space {
    Files,
    Objects,
}
impl Space {
    pub fn from_path(path: &str) -> Self {
        if path.starts_with("/console/api/user/objects/") {
            Self::Objects
        } else {
            Self::Files
        }
    }
}
impl Authority {
    pub(super) fn storage_port(&self, space: Space) -> Result<Arc<dyn Storage>> {
        match space {
            Space::Files => self.config.ports.user_files.clone(),
            Space::Objects => self.config.ports.user_objects.clone(),
        }
        .ok_or(Error::NotFound)
    }
    pub(super) async fn storage_work<T: Send + 'static>(
        &self,
        space: Space,
        transfer: bool,
        f: impl FnOnce(Arc<dyn Storage>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let files = self.storage_port(space)?;
        let slots = if transfer {
            &self.file_slots
        } else {
            &self.catalog_slots
        };
        let permit = slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("storage workers busy".into()))?;
        if transfer {
            return super::transfer::spawn_sync(move || {
                let result = f(files);
                drop(permit);
                result
            })?
            .await
            .map_err(|_| Error::ResourceExhausted("storage transfer worker failed".into()))?;
        }
        tokio::task::spawn_blocking(move || {
            let result = f(files);
            drop(permit);
            result
        })
        .await
        .map_err(|_| Error::ResourceExhausted("storage worker failed".into()))?
    }
    pub(super) async fn storage_access(
        &self,
        cookie: &str,
        csrf: Option<&str>,
        space: Space,
        share: &str,
        path: &str,
        action: &str,
    ) -> Result<crate::user::Access> {
        if space == Space::Files {
            validate_path(path)?;
        } else if path.is_empty() || path.len() > 4096 || path.contains('\0') {
            return Err(Error::InvalidArgument("invalid object key".into()));
        }
        if share.is_empty()
            || share.len() > 128
            || !share
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
        {
            return Err(Error::InvalidArgument("invalid storage id".into()));
        }
        let access = self.session_access(cookie, csrf).await?;
        if matches!(action, "put" | "mkdir" | "delete") {
            self.check_write_allowed(&access.principal, Some(&access.upload_owner))?;
        } else {
            self.check_read_allowed(&access.principal, Some(&access.upload_owner))?;
        }
        let allowed = match space {
            Space::Files => {
                access.resource("shares", "get", share)
                    && access.resource(
                        "files",
                        action,
                        &format!(
                            "{share}/{path}{}",
                            if action == "list" && !path.is_empty() {
                                "/"
                            } else {
                                ""
                            }
                        ),
                    )
            }
            Space::Objects => {
                let action = match action {
                    "get" => contracts::iam_actions::s3::GET_OBJECT,
                    "put" | "mkdir" => contracts::iam_actions::s3::PUT_OBJECT,
                    "delete" => contracts::iam_actions::s3::DELETE_OBJECT,
                    _ => return Err(Error::InvalidArgument("unknown object action".into())),
                };
                access.allows(action, &format!("arn:aws:s3:::{share}/{path}"))
            }
        };
        if !allowed {
            return Err(Error::Unauthorized);
        }
        Ok(access)
    }
}
