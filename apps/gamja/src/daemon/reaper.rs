use crate::backend::nfs::PersistentFiles;
use std::{sync::Arc, time::Duration};

pub async fn run(filesystem: Arc<PersistentFiles>, grace: Duration) {
    tokio::time::sleep(grace + Duration::from_secs(1)).await;
    filesystem.resume_reclamation();
    loop {
        let mut cursor = None;
        loop {
            let files = filesystem.clone();
            match tokio::task::spawn_blocking(move || files.reap_orphans(cursor, 128)).await {
                Ok(Ok(Some(next))) => cursor = Some(next),
                Ok(Ok(None)) => break,
                Ok(Err(error)) => {
                    eprintln!("Deferred filesystem orphan cleanup: {error}");
                    break;
                }
                Err(error) => {
                    eprintln!("Filesystem orphan worker failed: {error}");
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}
