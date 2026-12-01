//! Session/RBAC boundary for file shares; transfer buffers and actual workers remain bounded.
mod access;
mod command;
pub(super) mod transfer;
mod uploads;
use super::*;
use crate::user::storage::{Storage, validate_path};
use access::Space;
pub(super) const MAX_UPLOAD: u64 = 16 * 1024 * 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    share: String,
    #[serde(default)]
    path: String,
    after: Option<String>,
    #[serde(default = "limit")]
    limit: usize,
}
fn limit() -> usize {
    20
}
impl Authority {
    pub(super) async fn file_response<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        csrf: &str,
        path: &str,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes> + Unpin,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if self.config.console.is_none() {
            return Err(Error::NotFound);
        }
        let _request = self.enter()?;
        if path == "/console/api/user/files/shares" && request.method() == http::Method::GET {
            let access = self.session_access(cookie, None).await?;
            let mut shares = self
                .config
                .user_files
                .as_ref()
                .map_or_else(Vec::new, |f| f.shares());
            if shares.len() > 128
                || shares
                    .iter()
                    .any(|s| s.id.len() > 128 || s.name.len() > 256 || s.host.len() > 253)
            {
                return Err(Error::ResourceExhausted(
                    "file share metadata exceeds bounds".into(),
                ));
            }
            shares.retain(|s| access.resource("shares", "get", &s.id));
            let webdav_shares: Vec<_> = if self.config.webdav.is_some() {
                shares
                    .iter()
                    .filter(|s| access.resource("files", "list", &format!("{}/", s.id)))
                    .map(|s| &s.id)
                    .collect()
            } else {
                Vec::new()
            };
            return json(
                &serde_json::json!({"shares":shares,"max_upload_bytes":self.config.uploads.as_ref().map_or(MAX_UPLOAD,|p|p.max_bytes()),"resumable":self.config.uploads.is_some(),"webdav_endpoint":self.config.webdav.as_ref().map(|_|format!("{}/dav/",self.config.public_origin.origin().ascii_serialization())),"webdav_shares":webdav_shares}),
            );
        }
        if request.method() != http::Method::POST {
            return Err(Error::NotFound);
        }
        if path.ends_with("/command") {
            return self
                .storage_command(request, cookie, csrf, Space::from_path(path))
                .await;
        }
        if path.ends_with("/upload") {
            return self.file_upload(request, cookie, csrf).await;
        }
        let mut q: Query = body_json(request).await?;
        if Space::from_path(path) == Space::Objects && path.ends_with("/mkdir") {
            q.path = format!("{}/", q.path.trim_end_matches('/'));
        }
        if !(1..=64).contains(&q.limit) || q.after.as_ref().is_some_and(|c| c.len() > 5600) {
            return Err(Error::InvalidArgument("file page exceeds bounds"));
        }
        let action = match path {
            "/console/api/user/files/list" => "list",
            "/console/api/user/files/mkdir" | "/console/api/user/objects/mkdir" => "mkdir",
            _ => return Err(Error::NotFound),
        };
        let access = self
            .storage_access(
                cookie,
                Some(csrf),
                Space::from_path(path),
                &q.share,
                &q.path,
                action,
            )
            .await?;
        let space = Space::from_path(path);
        let files = self.storage_port(space)?;
        let share_config = files
            .shares()
            .into_iter()
            .find(|s| s.id == q.share)
            .ok_or(Error::NotFound)?;
        if action == "mkdir" {
            if !files.supports_mkdir(&q.share) {
                return Err(Error::InvalidArgument(
                    "folder markers unsupported on this binding",
                ));
            }
            if share_config.read_only {
                return Err(Error::Unauthorized);
            }
            let share = q.share;
            let path = q.path;
            self.storage_work(space, false, move |files| files.mkdir(&share, &path))
                .await?;
            return json(&serde_json::json!({"ok":true}));
        }
        let (share, path) = (q.share.clone(), q.path.clone());
        let directory = self
            .storage_work(space, false, move |files| files.stat(&share, &path))
            .await?;
        if directory.kind != "directory" {
            return Err(Error::InvalidArgument("path is not a directory"));
        }
        let revision = format!(
            "{}:files:{}",
            access.revision.as_deref().unwrap_or(""),
            directory.version
        );
        let scope = format!("files:{}", q.share);
        let after = q
            .after
            .as_ref()
            .map(|t| self.open_cursor(cookie, &scope, &q.path, &revision, t))
            .transpose()?;
        if after
            .as_ref()
            .is_some_and(|s| s.is_empty() || s.len() > 255 || s.contains('/'))
        {
            return Err(Error::InvalidArgument("invalid file cursor"));
        }
        let (share, path) = (q.share.clone(), q.path.clone());
        let mut page = self
            .storage_work(space, false, move |files| {
                files.list(&share, &path, after.as_deref(), q.limit)
            })
            .await?;
        if page.entries.len() > q.limit
            || page.entries.iter().any(|e| {
                e.name.is_empty()
                    || e.name.len() > 255
                    || e.name.contains('/')
                    || e.name.contains('\0')
                    || e.version.len() > 128
            })
            || page.next_cursor.as_ref().is_some_and(|c| c.len() > 255)
        {
            return Err(Error::ResourceExhausted(
                "file metadata exceeds bounds".into(),
            ));
        }
        if page.version != directory.version {
            return Err(Error::Conflict("directory changed while listing".into()));
        }
        page.entries.retain(|e| {
            let path = if q.path.is_empty() {
                e.name.clone()
            } else {
                format!("{}/{}", q.path, e.name)
            };
            access.resource(
                "files",
                if e.kind == "directory" { "list" } else { "get" },
                &format!(
                    "{}/{path}{}",
                    q.share,
                    if e.kind == "directory" { "/" } else { "" }
                ),
            )
        });
        let entries = page
            .entries
            .iter()
            .map(|entry| {
                let path = if q.path.is_empty() {
                    entry.name.clone()
                } else {
                    format!("{}/{}", q.path, entry.name)
                };
                let mut value =
                    serde_json::to_value(entry).map_err(|e| Error::Backend(Box::new(e)))?;
                let delete = !share_config.read_only
                    && access.resource("files", "delete", &format!("{}/{path}", q.share));
                value["can_replace"] = (!share_config.read_only
                    && entry.kind == "file"
                    && access.resource("files", "put", &format!("{}/{path}", q.share)))
                .into();
                value["can_delete"] = delete.into();
                value["can_move"] = delete.into();
                value["can_copy"] = (!share_config.read_only && entry.kind == "file").into();
                Ok(value)
            })
            .collect::<Result<Vec<_>>>()?;
        page.next_cursor = page
            .next_cursor
            .map(|after| self.seal_cursor(cookie, &scope, &q.path, &revision, &after))
            .transpose()?;
        let directory_object = format!(
            "{}/{}{}",
            q.share,
            q.path,
            if q.path.is_empty() { "" } else { "/" }
        );
        catalog_json(
            &serde_json::json!({"entries":entries,"next_cursor":page.next_cursor,"read_only":share_config.read_only,"can_upload":!share_config.read_only&&access.resource("files","put",&directory_object),"can_mkdir":!share_config.read_only&&access.resource("files","mkdir",&directory_object),"directory_version":directory.version}),
        )
    }
}
