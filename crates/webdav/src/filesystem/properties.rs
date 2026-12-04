use super::*;
use auth::user::storage::FileProperty;
impl Files {
    pub(super) async fn properties(&self, p: &str) -> FsResult<Vec<FileProperty>> {
        let scope = self.0.clone();
        let path = p.to_owned();
        self.0
            .state()
            .work(move || {
                scope
                    .state()
                    .files
                    .as_properties()
                    .ok_or(model::Error::InvalidArgument(
                        "file properties unsupported".into(),
                    ))?
                    .properties(scope.share(), &path)
            })
            .await
            .map_err(|e| error(&self.0, e))
    }
    pub(super) async fn patch(
        &self,
        p: &DavPath,
        patch: Vec<(bool, DavProp)>,
    ) -> FsResult<Vec<(http::StatusCode, DavProp)>> {
        let path = path(p)?;
        self.require(&path, "put")?;
        let invalid = |p: &DavProp| {
            p.namespace.as_deref() == Some("DAV:")
                || p.name.is_empty()
                || p.name.len() > 255
                || p.namespace.as_ref().is_some_and(|n| n.len() > 2048)
        };
        if patch.iter().any(|(_, p)| invalid(p)) {
            return Ok(patch
                .into_iter()
                .map(|(_, p)| {
                    (
                        if invalid(&p) {
                            http::StatusCode::FORBIDDEN
                        } else {
                            http::StatusCode::FAILED_DEPENDENCY
                        },
                        p,
                    )
                })
                .collect());
        }
        let changes = patch
            .iter()
            .map(|(set, p)| {
                (
                    *set,
                    FileProperty {
                        namespace: p.namespace.clone().unwrap_or_default(),
                        name: p.name.clone(),
                        value: p.xml.clone().unwrap_or_default(),
                    },
                )
            })
            .collect::<Vec<_>>();
        let node = self.node(&path).await?;
        let scope = self.0.clone();
        let modified = self
            .0
            .state()
            .work(move || {
                scope
                    .state()
                    .files
                    .as_properties()
                    .ok_or(model::Error::InvalidArgument(
                        "file properties unsupported".into(),
                    ))?
                    .patch_properties(scope.share(), &path, &node.version, &changes)
            })
            .await
            .map_err(|e| error(&self.0, e))?;
        self.0
            .publish_node(modified)
            .map_err(|_| FsError::GeneralFailure)?;
        Ok(patch
            .into_iter()
            .map(|(_, p)| (http::StatusCode::OK, p))
            .collect())
    }
}
