//! Policy-filtered catalog responses; private backend positions remain sealed, fixed-size cursors.
use super::*;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    bucket: Option<String>,
    #[serde(default)]
    prefix: String,
    after: Option<String>,
    #[serde(default = "page_limit")]
    limit: usize,
    #[serde(default)]
    folders: bool,
}
fn page_limit() -> usize {
    64
}
impl Authority {
    pub(super) async fn user_catalog<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        csrf: &str,
        query: &str,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if self.config.ports.console.is_none() {
            return Err(Error::NotFound);
        }
        let _permit = self.enter()?;
        let post = request.method() == http::Method::POST;
        let access = self
            .session_access(cookie, if post { Some(csrf) } else { None })
            .await?;
        self.check_read_allowed(&access.principal, Some(&access.upload_owner))?;
        let q = parse_catalog_query(request, post, query).await?;
        let Some(catalog) = self.config.ports.user_catalog.clone() else {
            return json(&serde_json::json!({"buckets":[],"objects":[],"next_cursor":null}));
        };
        let visible = visible_catalog_buckets(catalog.as_ref(), &access)?;
        let Some(bucket) = q.bucket.clone() else {
            return json(
                &serde_json::json!({"buckets":visible,"endpoint":self.config.network.s3_endpoint}),
            );
        };
        if !visible.contains(&bucket) {
            return Err(Error::Unauthorized);
        }
        let revision = format!(
            "{}{}",
            access.revision.as_deref().unwrap_or(""),
            if q.folders { ":folders-v1" } else { "" }
        );
        let after =
            self.resolve_catalog_cursor(cookie, &bucket, &q.prefix, &revision, q.after.clone())?;
        let (mut page, access) = self
            .fetch_catalog_page(catalog, access, &bucket, &q, after)
            .await?;
        page.next_cursor = page
            .next_cursor
            .map(|after| self.seal_cursor(cookie, &bucket, &q.prefix, &revision, &after))
            .transpose()?;
        self.build_catalog_response(&bucket, &q.prefix, page, &access)
    }

    fn resolve_catalog_cursor(
        &self,
        cookie: &str,
        bucket: &str,
        prefix: &str,
        revision: &str,
        after: Option<String>,
    ) -> Result<Option<String>> {
        match after {
            Some(token) if token.starts_with("c1.") => {
                Some(self.open_cursor(cookie, bucket, prefix, revision, &token)).transpose()
            }
            Some(raw) if !self.has_rbac() && raw.len() <= 4096 => Ok(Some(raw)),
            Some(_) => Err(Error::InvalidArgument(
                "opaque catalog cursor required".into(),
            )),
            None => Ok(None),
        }
    }

    async fn fetch_catalog_page(
        &self,
        catalog: Arc<dyn crate::user::Catalog>,
        access: crate::user::Access,
        bucket: &str,
        q: &Query,
        after: Option<String>,
    ) -> Result<(crate::user::listing::Listing, crate::user::Access)> {
        let permit = self
            .catalog_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("catalog workers busy".into()))?;
        let requested = bucket.to_owned();
        let prefix = q.prefix.clone();
        let limit = q.limit;
        let folders = q.folders;
        tokio::task::spawn_blocking(move || {
            let result = crate::user::listing::list(
                catalog.as_ref(),
                &access,
                &requested,
                &prefix,
                after.as_deref(),
                limit,
                folders,
            )
            .map(|page| (page, access));
            drop(catalog);
            drop(permit);
            result
        })
        .await
        .map_err(|_| Error::ResourceExhausted("catalog worker failed".into()))?
    }

    fn build_catalog_response(
        &self,
        bucket: &str,
        prefix: &str,
        page: crate::user::listing::Listing,
        access: &crate::user::Access,
    ) -> Result<Response<Full<Bytes>>> {
        let enabled = self.config.ports.user_objects.is_some();
        let directory = format!("arn:aws:s3:::{bucket}/{prefix}");
        let can_upload =
            enabled && access.allows(contracts::iam_actions::s3::PUT_OBJECT, &directory);
        let objects = page
            .objects
            .into_iter()
            .map(|entry| {
                let resource = format!("arn:aws:s3:::{}/{}", bucket, entry.key);
                let available = enabled && entry.version.is_some();
                let mut value = serde_json::to_value(&entry).map_err(Error::backend)?;
                let delete = available
                    && access.allows(contracts::iam_actions::s3::DELETE_OBJECT, &resource);
                value["can_replace"] = (available
                    && access.allows(contracts::iam_actions::s3::PUT_OBJECT, &resource))
                .into();
                value["can_delete"] = delete.into();
                value["can_copy"] = available.into();
                value["can_move"] = delete.into();
                Ok(value)
            })
            .collect::<Result<Vec<_>>>()?;
        catalog_json(
            &serde_json::json!({"objects":objects,"prefixes":page.prefixes,"next_cursor":page.next_cursor,"can_upload":can_upload,"can_mkdir":can_upload&&self.config.ports.user_objects.as_ref().is_some_and(|p|p.supports_mkdir(bucket)),"max_upload_bytes":self.config.ports.uploads.as_ref().map_or(super::storage::MAX_UPLOAD,|p|p.max_bytes()),"resumable":self.config.ports.uploads.is_some()}),
        )
    }
}

async fn parse_catalog_query<B>(request: Request<B>, post: bool, query: &str) -> Result<Query>
where
    B: BodyExt<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let q = if post {
        body_json::<Query, _>(request).await?
    } else {
        let fields = form(query.as_bytes())?;
        let prefix = fields.get("prefix").cloned().unwrap_or_default();
        Query {
            bucket: fields.get("bucket").cloned(),
            folders: fields.get("folders").is_some_and(|v| v == "true"),
            after: fields
                .get("after_suffix")
                .map(|s| format!("{prefix}{s}"))
                .or_else(|| fields.get("after").cloned()),
            prefix,
            limit: fields
                .get("limit")
                .map(|n| n.parse())
                .transpose()
                .map_err(|_| Error::InvalidArgument("invalid catalog limit".into()))?
                .unwrap_or(64),
        }
    };
    if !(1..=64).contains(&q.limit)
        || q.prefix.len() > 4096
        || q.after.as_ref().is_some_and(|s| s.len() > 5600)
    {
        return Err(Error::InvalidArgument(
            "catalog request exceeds bounds".into(),
        ));
    }
    Ok(q)
}

fn visible_catalog_buckets(
    catalog: &dyn crate::user::Catalog,
    access: &crate::user::Access,
) -> Result<Vec<String>> {
    let names = catalog.buckets();
    if names.len() > 128
        || names.iter().any(|n| {
            n.is_empty()
                || n.len() > 63
                || !n
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        })
    {
        return Err(Error::InvalidArgument(
            "invalid catalog bucket names".into(),
        ));
    }
    Ok(names
        .into_iter()
        .filter(|name| {
            access.allows(
                contracts::iam_actions::s3::LIST_BUCKET,
                &format!("arn:aws:s3:::{name}"),
            )
        })
        .collect())
}
