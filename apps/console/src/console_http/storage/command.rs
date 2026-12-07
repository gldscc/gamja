use super::*;
use std::sync::atomic::{AtomicBool, Ordering};
struct CancelOnDrop(Arc<AtomicBool>);
impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    operation: String,
    share: String,
    path: String,
    version: String,
    target: Option<String>,
    target_share: Option<String>,
}
impl ConsoleHttpHandler {
    pub(super) async fn storage_command<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        csrf: &str,
        space: Space,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let q: Command = body_json(request).await?;
        if q.version.is_empty() || q.version.len() > 128 {
            return Err(Error::InvalidArgument("source version required".into()));
        }
        let source_action = match q.operation.as_str() {
            "delete" => "delete",
            "copy" => "get",
            "move" if space == Space::Files => "delete",
            "move" => "get",
            _ => return Err(Error::InvalidArgument("unknown storage command".into())),
        };
        self.storage_access(cookie, Some(csrf), space, &q.share, &q.path, source_action)
            .await?;
        if q.operation == "move" && space == Space::Objects {
            self.storage_access(cookie, Some(csrf), space, &q.share, &q.path, "delete")
                .await?;
        }
        let files = self.storage_port(space)?;
        if files
            .shares()
            .iter()
            .find(|s| s.id == q.share)
            .is_none_or(|s| s.read_only)
        {
            return Err(Error::Unauthorized);
        }
        if q.operation == "delete" {
            self.storage_work(space, false, move |f| {
                f.delete(&q.share, &q.path, &q.version)
            })
            .await?;
            return json(&serde_json::json!({"ok":true}));
        }
        let target = q
            .target
            .ok_or(Error::InvalidArgument("destination required".into()))?;
        let destination = q.target_share.unwrap_or_else(|| q.share.clone());
        self.storage_access(cookie, Some(csrf), space, &destination, &target, "put")
            .await?;
        if q.share == destination && q.path == target {
            return Err(Error::InvalidArgument(
                "choose a different destination".into(),
            ));
        }
        if files
            .shares()
            .iter()
            .find(|s| s.id == destination)
            .is_none_or(|s| s.read_only)
        {
            return Err(Error::Unauthorized);
        }
        let cancel = Arc::new(AtomicBool::new(false));
        let _cancel = CancelOnDrop(cancel.clone());
        if q.operation == "copy" {
            let node = self
                .storage_work(space, true, move |f| {
                    f.copy(
                        &q.share,
                        &q.path,
                        &q.version,
                        &destination,
                        &target,
                        &cancel,
                    )
                })
                .await?;
            json(&serde_json::json!({"ok":true,"item":node}))
        } else {
            let outcome = self
                .storage_work(space, true, move |f| {
                    f.move_item(
                        &q.share,
                        &q.path,
                        &q.version,
                        &destination,
                        &target,
                        &cancel,
                    )
                })
                .await?;
            json(&outcome)
        }
    }
}
