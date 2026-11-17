mod config;
pub mod native;
mod reaper;
pub use config::Settings;

use crate::{
    backend::nfs::{Export, PersistentFiles},
    store,
};
use contracts::ObjectService;
use model::{DatasetId, Error, Result};
use std::{path::Path, sync::Arc};

pub fn run(root: &Path, configuration: &Path) -> Result<()> {
    let settings = Settings::read(configuration)?;
    let mut config = storage::config::Config::default();
    config.memory.metadata_cache_bytes = settings.metadata_cache_bytes;
    let services = store::open_services(root, &config)?;
    let mut cursor = None;
    loop {
        let batch = services.objects.reconcile(cursor, 128)?;
        if batch.scanned == 0 {
            break;
        }
        cursor = batch.next_cursor;
    }
    let nfs = if let Some(nfs) = &settings.nfs {
        let path = root.join("filesystem.redb");
        let filesystem = Arc::new(
            if path.exists() {
                PersistentFiles::open(
                    &path,
                    DatasetId(nfs.dataset),
                    services.metadata.clone(),
                    services.blob.clone(),
                    settings.filesystem_cache_bytes,
                )
            } else {
                PersistentFiles::create(
                    &path,
                    DatasetId(nfs.dataset),
                    services.metadata.clone(),
                    services.blob.clone(),
                    settings.filesystem_cache_bytes,
                )
            }
            .map_err(|e| Error::Backend(Box::new(e)))?,
        );
        if nfs.root_mode.is_some() || nfs.root_uid.is_some() || nfs.root_gid.is_some() {
            filesystem
                .setattr(
                    1,
                    &filesystem::model::SetAttributes {
                        mode: nfs.root_mode,
                        uid: nfs.root_uid,
                        gid: nfs.root_gid,
                        ..Default::default()
                    },
                )
                .map_err(|e| Error::Backend(Box::new(e)))?;
        }
        filesystem.suspend_reclamation();
        let export =
            Arc::new(Export::new(filesystem.clone()).map_err(|e| Error::Backend(Box::new(e)))?);
        let mut config = nfs::Config::new(root.join("nfs-state"));
        config.root_squash = nfs.root_squash;
        config.read_only = nfs.read_only;
        config.max_connections = nfs.max_connections;
        config.allowed_peers = nfs.allowed_peers.clone();
        let grace = config.lease;
        let server = nfs::Server::bind(nfs.bind, export, config)?;
        eprintln!("NFSv4.0 listening on {}", server.local_addr()?);
        Some((server.start()?, filesystem, grace))
    } else {
        None
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(settings.max_blocking_workers)
        .build()?;
    let result = runtime.block_on(async {
        let orphan_cleanup = nfs
            .as_ref()
            .map(|(_, filesystem, grace)| tokio::spawn(reaper::run(filesystem.clone(), *grace)));
        let result = if let Some(s3) = &settings.s3 {
            let config = s3.build(root)?;
            let backend: Arc<dyn ObjectService> = services.objects.clone();
            let gateway = s3::Gateway::new(backend, config)?;
            let listener = tokio::net::TcpListener::bind(s3.bind).await?;
            eprintln!("S3 listening on {}", listener.local_addr()?);
            gateway
                .serve(listener, async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
        } else {
            tokio::signal::ctrl_c().await?;
            Ok(())
        };
        if let Some(task) = orphan_cleanup {
            task.abort();
        }
        result
    });
    if let Some((nfs, _, _)) = nfs {
        nfs.shutdown()?;
    }
    runtime.shutdown_timeout(std::time::Duration::from_secs(30));
    result
}
