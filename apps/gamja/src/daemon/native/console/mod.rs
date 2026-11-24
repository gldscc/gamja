//! Console composition only. The auth authority owns and drains the sampler.
pub(super) mod containers;
mod files;
mod objects;
pub(super) mod registry;
use dashboard::{Dashboard, Settings, model::Service};
mod management;
mod membership;
mod provider;
pub(super) mod uploads;
mod user;
use provider::NativeProvider;
pub(super) fn recover_members(settings: &super::config::Settings) -> Result<()> {
    membership::recover_with_identity(
        settings.devices(),
        &settings.console.join_candidates,
        settings.expected_group()?,
    )
}
pub(super) fn members(settings: &super::config::Settings) -> Result<Vec<std::path::PathBuf>> {
    let selected = membership::resolve_with_identity(
        settings.devices(),
        &settings.console.join_candidates,
        settings.expected_group()?,
    )?;
    if let Some(record) = super::operation::read(&settings.control_socket)
        .ok()
        .flatten()
        && record.group != super::control::hex(&membership::identity(&selected[0])?)
    {
        return Err(model::Error::Conflict(
            "configured replacement belongs to another group".into(),
        ));
    }
    Ok(selected)
}
pub(super) fn inspect_members(settings: &super::Settings) -> Result<String> {
    let expected = settings.expected_group()?;
    let selection = membership::resolve_with_identity(
        settings.devices(),
        &settings.console.join_candidates,
        expected,
    );
    let selected = selection.as_ref().ok();
    let group =
        expected.or_else(|| selected.and_then(|paths| membership::identity(&paths[0]).ok()));
    let mut paths = settings.devices().to_vec();
    for candidate in &settings.console.join_candidates {
        if !paths.contains(candidate) {
            paths.push(candidate.clone());
        }
    }
    let candidates: Vec<_> = paths
        .iter()
        .map(|path| {
            let state = if selected.is_some_and(|members| members.contains(path)) {
                dashboard::model::CandidateState::MatchingMember
            } else {
                membership::inventory::classify(path, group, |_, _| false)
            };
            serde_json::json!({"path": path.to_string_lossy(), "state": state})
        })
        .collect();
    serde_json::to_string_pretty(&serde_json::json!({
        "pool_id": group.map(|id| super::control::hex(&id)),
        "resolved_members": selected,
        "selection_error": selection.as_ref().err().map(|error| error.to_string()),
        "candidates": candidates,
        "unapproved_devices": membership::inventory::discover(paths.iter().map(std::path::PathBuf::as_path)),
    }))
    .map_err(|error| ::model::Error::Backend(Box::new(error)))
}
use model::Result;
use std::{
    net::SocketAddr,
    sync::{Arc, Weak},
};

pub struct Observer(Weak<NativeProvider>);
pub async fn attach(
    config: &mut auth::Config,
    owner: &Arc<pool::approval::Owner>,
    settings: &super::config::Console,
    commands: tokio::sync::mpsc::Sender<super::control::Command>,
    handoff: bool,
    socket: std::path::PathBuf,
) -> Result<Observer> {
    if !settings.enabled {
        return Ok(Observer(Weak::new()));
    }
    let store = owner.raw_store();
    config.console_group = Some(super::control::hex(&store.id()));
    let weak_store = Arc::downgrade(&store);
    let provider = Arc::new(NativeProvider::new(store, Vec::new())?);
    provider.set_manager(Arc::new(management::Native {
        store: weak_store,
        blob: Arc::downgrade(&owner.pool().blob()),
        owner: Arc::downgrade(owner),
        commands,
        candidates: settings.join_candidates.clone(),
        handoff,
        socket,
    }));
    config.console = Some(
        Dashboard::new(
            provider.clone(),
            Settings {
                interval: std::time::Duration::from_secs(settings.interval_seconds),
                history_samples: settings.history_samples,
            },
        )
        .await?,
    );
    Ok(Observer(Arc::downgrade(&provider)))
}
impl Observer {
    pub fn ready(
        &self,
        auth: SocketAddr,
        s3: Option<SocketAddr>,
        nfs: Option<SocketAddr>,
        registry: Option<SocketAddr>,
    ) -> Result<()> {
        let Some(provider) = self.0.upgrade() else {
            return Ok(());
        };
        let mut services = Vec::new();
        for (name, address) in [
            ("Console / IAM", Some(auth)),
            ("S3", s3),
            ("NFSv4.0", nfs),
            ("OCI Registry", registry),
        ] {
            if let Some(address) = address {
                services.push(Service {
                    name: name.into(),
                    state: "ready".into(),
                    endpoint: Some(address.to_string()),
                    detail: String::new(),
                });
            }
        }
        provider.set_services(services)
    }
}

pub(super) fn attach_user(
    config: &mut auth::Config,
    objects: Arc<dyn contracts::ObjectService>,
    buckets: std::collections::BTreeMap<String, u64>,
    shared_dataset: Option<u64>,
) {
    config.user_objects = Some(Arc::new(self::objects::Native {
        objects: objects.clone(),
        buckets: buckets.clone(),
        shared_dataset,
    }));
    config.user_catalog = Some(Arc::new(user::Native { objects, buckets }));
}

pub(super) fn attach_files(
    config: &mut auth::Config,
    files: Arc<pool::Files>,
    nfs: &super::config::Nfs,
) -> Arc<std::sync::atomic::AtomicU16> {
    let port = Arc::new(std::sync::atomic::AtomicU16::new(
        nfs.public_port.unwrap_or(nfs.bind.port()),
    ));
    let host = nfs.public_host.clone().unwrap_or_else(|| {
        config
            .public_origin
            .host_str()
            .unwrap_or("localhost")
            .to_owned()
    });
    config.user_files = Some(Arc::new(self::files::Native {
        files,
        port: port.clone(),
        share: auth::user::storage::Share {
            id: format!("dataset-{}", nfs.dataset),
            name: format!("dataset-{}", nfs.dataset),
            host,
            port: nfs.bind.port(),
            read_only: nfs.read_only,
            export_path: "/".into(),
        },
    }));
    port
}
