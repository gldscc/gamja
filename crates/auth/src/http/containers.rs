//! Cookie + current role policy authorize each lifecycle operation; data adapters never decide policy.
use super::*;
use contracts::containers::{Create, Kind};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Command {
    operation: String,
    kind: Kind,
    name: String,
    revision: Option<u64>,
    #[serde(default)]
    read_only: bool,
    uid: Option<u32>,
    gid: Option<u32>,
    mode: Option<u32>,
}
impl Authority {
    pub(super) async fn containers_response<B>(
        &self,
        request: Request<B>,
        cookie: &str,
        csrf: &str,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if self.config.ports.console.is_none() {
            return Err(Error::NotFound);
        }
        let _request = self.enter()?;
        let a = self.session_access(cookie, Some(csrf)).await?;
        let command: Command = body_json(request).await?;
        let is_bucket = command.kind == Kind::Bucket;
        let port = self
            .config
            .ports
            .containers
            .clone()
            .ok_or(Error::NotFound)?;
        let permit = self
            .catalog_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("catalog workers busy".into()))?;
        if !["list", "create", "delete"].contains(&command.operation.as_str()) {
            return Err(Error::InvalidArgument("invalid container operation".into()));
        }
        if command.operation != "list" {
            self.check_write_allowed(&a.principal, Some(&a.upload_owner))?;
        } else {
            self.check_read_allowed(&a.principal, Some(&a.upload_owner))?;
        }
        if command.operation != "list"
            && !a.allows_container(is_bucket, &command.operation, &command.name)
        {
            return Err(Error::Unauthorized);
        }
        let result = tokio::task::spawn_blocking(move || -> Result<serde_json::Value> {
            let _permit = permit;
            match command.operation.as_str() {
                "list" => {
                    let records = port.containers(command.kind)?;
                    let visible = records
                        .into_iter()
                        .filter(|container| a.allows_container(is_bucket, "get", &container.id))
                        .map(|container| {
                            let mut value =
                                serde_json::to_value(&container).map_err(Error::backend)?;
                            value["can_delete"] = a
                                .allows_container(is_bucket, "delete", &container.name)
                                .into();
                            Ok(value)
                        })
                        .collect::<Result<Vec<_>>>()?;
                    Ok(serde_json::json!({
                        "containers": visible,
                        "can_create": a.allows_container(is_bucket, "create", "*"),
                    }))
                }
                "create" => {
                    let container = port.create(Create {
                        kind: command.kind,
                        name: command.name,
                        read_only: command.read_only,
                        uid: command.uid,
                        gid: command.gid,
                        mode: command.mode,
                    })?;
                    Ok(serde_json::json!({"container": container}))
                }
                "delete" => {
                    let revision = command
                        .revision
                        .ok_or(Error::InvalidArgument("container revision required".into()))?;
                    port.delete(command.kind, &command.name, revision)?;
                    Ok(serde_json::json!({"ok": true}))
                }
                _ => unreachable!(),
            }
        })
        .await
        .map_err(|_| Error::ResourceExhausted("catalog worker failed".into()))??;
        catalog_json(&result)
    }
}
