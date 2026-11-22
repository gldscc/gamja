use model::io::trace;
use model::{Error, Result};
use pool::{CheckpointReadiness, ObjectCheckpointSelection};
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{Notify, watch},
    task::JoinHandle,
    time::Instant,
};

const CHECKPOINT_WINDOW: Duration = Duration::from_millis(20);
const OBJECT_CHECKPOINT_WINDOW: Duration = Duration::from_millis(150);

#[repr(u8)]
enum CheckpointRelease {
    Full = 1,
    Deadline = 2,
    Retry = 3,
    Legacy = 4,
    Files = 5,
}

pub(crate) fn start_journal(
    pool: Arc<pool::Pool>,
    mut stopping: watch::Receiver<bool>,
    files_enabled: bool,
) -> Result<Option<JoinHandle<Result<()>>>> {
    let objects_enabled = pool.has_object_journal();
    if !objects_enabled && !files_enabled {
        return Ok(None);
    }
    let ready = Arc::new(Notify::new());
    if objects_enabled {
        let wake = ready.clone();
        pool.set_object_journal_waker(move || wake.notify_one())?;
    }
    if files_enabled {
        let wake = ready.clone();
        pool.set_files_journal_waker(move || wake.notify_one())?;
    }
    Ok(Some(tokio::spawn(async move {
        while !*stopping.borrow() {
            tokio::select! {
                _ = stopping.changed() => break,
                _ = ready.notified() => {}
            }
            let mut first = true;
            let mut retry = false;
            let mut prefer_objects = false;
            let mut files_deadline = None;
            let mut object_deadline = None;
            let mut due_join_tried = false;
            loop {
                if *stopping.borrow() {
                    return Ok(());
                }
                if object_deadline.is_none() {
                    due_join_tried = false;
                }
                let allow_files = files_enabled && (!objects_enabled || !prefer_objects);
                let release = if allow_files && pool.files_checkpoint_ready()? {
                    Some(CheckpointRelease::Files)
                } else if !objects_enabled {
                    None
                } else if retry {
                    Some(CheckpointRelease::Retry)
                } else {
                    wait_for_checkpoint(
                        &pool,
                        &ready,
                        &mut stopping,
                        first,
                        files_enabled,
                        prefer_objects,
                        &mut object_deadline,
                    )
                    .await?
                };
                if *stopping.borrow() {
                    return Ok(());
                }
                let release =
                    if release.is_none() && files_enabled && pool.files_checkpoint_ready()? {
                        Some(CheckpointRelease::Files)
                    } else {
                        release
                    };
                let Some(release) = release else {
                    break;
                };
                if matches!(release, CheckpointRelease::Files) {
                    // A partial prefix can absorb more approvals in the same bounded cut.
                    let deadline =
                        *files_deadline.get_or_insert_with(|| Instant::now() + CHECKPOINT_WINDOW);
                    while tokio::time::Instant::now() < deadline && !pool.files_checkpoint_due()? {
                        if objects_enabled
                            && pool.object_journal_checkpoint_readiness()?
                                == CheckpointReadiness::Full
                        {
                            break;
                        }
                        tokio::select! {
                            _ = stopping.changed() => return Ok(()),
                            _ = tokio::time::sleep_until(deadline) => break,
                            _ = ready.notified() => {}
                        }
                    }
                }
                let files = matches!(release, CheckpointRelease::Files)
                    || (matches!(release, CheckpointRelease::Deadline)
                        && files_enabled
                        && !due_join_tried
                        && pool.files_checkpoint_due()?);
                let join_deadline = object_deadline;
                if files {
                    files_deadline = None;
                }
                prefer_objects = files;
                let release_ns =
                    (!files && trace::joint_cow_probe_enabled()).then(trace::monotonic_ns);
                if !files {
                    first = false;
                    object_deadline = None;
                }
                let checkpoint_pool = pool.clone();
                let dispatch_ns = release_ns.map(|_| trace::monotonic_ns());
                let completed = tokio::task::spawn_blocking(move || {
                    let worker_ns = dispatch_ns.map(|_| trace::monotonic_ns());
                    let result = model::io::with_class(model::io::Class::Control, || {
                        if files {
                            return commit_files_checkpoint(
                                &checkpoint_pool,
                                objects_enabled,
                                join_deadline,
                            ).map(|whole_batch| (1, whole_batch));
                        }
                        checkpoint_pool.checkpoint_object_journal_observed(dispatch_ns)
                            .map(|objects| (objects, false))
                    });
                    if let (Some(release_ns), Some(dispatch_ns), Some(worker_ns)) =
                        (release_ns, dispatch_ns, worker_ns)
                    {
                        let done_ns = trace::monotonic_ns();
                        eprintln!(
                            "s3_checkpoint_dispatch_probe pid={} reason={} release_ns={release_ns} dispatch_ns={dispatch_ns} worker_ns={worker_ns} done_ns={done_ns} objects={} ok={}",
                            std::process::id(),
                            release as u8,
                            result.as_ref().map_or(0, |(objects, _)| *objects),
                            u8::from(result.is_ok()),
                        );
                    }
                    result
                })
                .await
                .map_err(|_| {
                    Error::ResourceExhausted("Native journal checkpoint worker failed".into())
                })?;
                // A joint refusal must leave the overdue S3 batch next in line.
                if files && join_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    due_join_tried = true;
                }
                match completed {
                    Ok((0, _)) if !files_enabled || !pool.files_checkpoint_ready()? => break,
                    Ok((_, whole_batch)) => {
                        if whole_batch {
                            object_deadline = None;
                        }
                        retry = false;
                    }
                    Err(Error::ResourceExhausted(_) | Error::Conflict(_)) => {
                        retry = !files;
                        if files {
                            files_deadline = Some(tokio::time::Instant::now());
                        }
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(())
    })))
}

fn commit_files_checkpoint(
    pool: &pool::Pool,
    objects_enabled: bool,
    object_deadline: Option<Instant>,
) -> Result<bool> {
    if objects_enabled {
        match pool.object_journal_checkpoint_readiness()? {
            CheckpointReadiness::Full => {
                return pool
                    .checkpoint_files_journal_with_objects(ObjectCheckpointSelection::Prefix)
                    .map(|_| false);
            }
            CheckpointReadiness::Partial
                if object_deadline.is_some_and(|deadline| Instant::now() >= deadline) =>
            {
                // The partial batch is already due. Avoid trading one root for
                // the same number of roots by taking only part of that batch.
                return pool
                    .checkpoint_files_journal_with_objects(ObjectCheckpointSelection::WholeBatch);
            }
            _ => {}
        }
    }
    pool.checkpoint_files_journal().map(|()| false)
}

async fn wait_for_checkpoint(
    pool: &pool::Pool,
    ready: &Notify,
    stopping: &mut watch::Receiver<bool>,
    first: bool,
    files_enabled: bool,
    prefer_objects: bool,
    object_deadline: &mut Option<Instant>,
) -> Result<Option<CheckpointRelease>> {
    loop {
        if files_enabled && !prefer_objects && pool.files_checkpoint_ready()? {
            return Ok(Some(CheckpointRelease::Files));
        }
        match pool.object_journal_checkpoint_readiness()? {
            CheckpointReadiness::Empty => {
                *object_deadline = None;
                return Ok(None);
            }
            CheckpointReadiness::Full => return Ok(Some(CheckpointRelease::Full)),
            CheckpointReadiness::Legacy => {
                let ready = !first
                    || tokio::select! {
                        _ = stopping.changed() => false,
                        _ = tokio::time::sleep(Duration::from_millis(8)) => true,
                    };
                return Ok(ready.then_some(CheckpointRelease::Legacy));
            }
            CheckpointReadiness::Partial => {
                // With a Files journal, preserve the shorter joint-publication window.
                let window = if files_enabled {
                    CHECKPOINT_WINDOW
                } else {
                    OBJECT_CHECKPOINT_WINDOW
                };
                let deadline = *object_deadline.get_or_insert_with(|| Instant::now() + window);
                if Instant::now() >= deadline {
                    return Ok(Some(CheckpointRelease::Deadline));
                }
                // A partial S3 batch can keep collecting through an urgent Files cut.
                if files_enabled && prefer_objects && pool.files_checkpoint_due()? {
                    if trace::joint_cow_probe_enabled() {
                        let remaining = deadline.saturating_duration_since(Instant::now());
                        eprintln!("files_s3_preempt remaining_ns={}", remaining.as_nanos());
                    }
                    return Ok(Some(CheckpointRelease::Files));
                }
                tokio::select! {
                    _ = stopping.changed() => return Ok(None),
                    _ = tokio::time::sleep_until(deadline) => return Ok(Some(CheckpointRelease::Deadline)),
                    _ = ready.notified() => {}
                }
            }
        }
    }
}

pub(crate) async fn journal_exit(task: &mut Option<JoinHandle<Result<()>>>) -> Result<()> {
    match task.as_mut() {
        None => std::future::pending().await,
        Some(task) => task.await.map_err(|_| {
            Error::ResourceExhausted("Native journal checkpoint task failed".into())
        })?,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use filesystem::{
        BLOCK_BYTES,
        model::{Kind, SetAttributes},
    };
    use model::{DatasetId, ObjectCondition};
    use pool::Pool;
    use std::{future::poll_fn, pin::pin, task::Poll};
    use volume::Limits;

    #[tokio::test(flavor = "current_thread")]
    async fn worker_commits_ready_files_and_s3_in_one_root() -> Result<()> {
        check_worker_roots(8, 1, false).await?;
        check_worker_roots(1, 2, false).await?;
        check_worker_roots(1, 1, true).await
    }

    fn provisioned_pool(dataset: DatasetId) -> Result<(tempfile::TempDir, Arc<Pool>, u64)> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("pool.img");
        let paths = std::slice::from_ref(&image);
        let limits = Limits::default();
        let file_error = |error| Error::Backend(Box::new(error));
        let mut pool = Pool::create_image(&image, 256 << 20, limits.clone())?;
        pool.enable_object_journal()?;
        let files = pool.filesystem(dataset, true)?;
        let inode = files
            .create_node(1, "file", Kind::File, &SetAttributes::default(), None)
            .map_err(file_error)?;
        files
            .write(inode, 0, &[3; BLOCK_BYTES])
            .map_err(file_error)?;
        drop((files, pool));
        Pool::provision_files_journal(paths, limits.clone(), dataset)?;
        Pool::approve_files_overwrite(paths, limits.clone(), inode, 0, &[3; BLOCK_BYTES])?;
        let pool = Arc::new(Pool::open(paths, limits)?);
        Ok((dir, pool, inode))
    }

    #[tokio::test(flavor = "current_thread")]
    async fn files_pressure_wakes_partial_s3_without_extending_its_deadline() -> Result<()> {
        let dataset = DatasetId(7);
        let (_dir, pool, inode) = provisioned_pool(dataset)?;
        let files = pool.filesystem(dataset, false)?;
        let file_error = |error| Error::Backend(Box::new(error));
        let ready = Arc::new(Notify::new());
        let wake = ready.clone();
        pool.set_files_journal_waker(move || wake.notify_one())?;
        let objects = pool.user_objects();
        let put = |index| {
            objects.put_object_bytes(
                dataset,
                &format!("object-{index}"),
                &[9; BLOCK_BYTES],
                ObjectCondition::Missing,
                &[],
            )
        };
        put(0)?;
        assert_eq!(
            pool.object_journal_checkpoint_readiness()?,
            CheckpointReadiness::Partial
        );
        let (_stop, mut stopping) = watch::channel(false);
        // Drive a real Notify wake without relying on how long fixture I/O takes.
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut object_deadline = Some(deadline);
        {
            let mut wait = pin!(wait_for_checkpoint(
                &pool,
                &ready,
                &mut stopping,
                false,
                true,
                true,
                &mut object_deadline,
            ));
            assert!(
                poll_fn(|cx| Poll::Ready(wait.as_mut().poll(cx)))
                    .await
                    .is_pending()
            );

            for index in 0..4 {
                let attrs = files.getattr(inode).map_err(file_error)?;
                assert_eq!(
                    files
                        .write_journal_checked(
                            inode,
                            attrs.generation,
                            attrs.change,
                            0,
                            &[index; BLOCK_BYTES],
                        )
                        .map_err(file_error)?,
                    Some(BLOCK_BYTES)
                );
            }
            assert!(pool.files_checkpoint_due()?);
            assert!(matches!(
                poll_fn(|cx| Poll::Ready(wait.as_mut().poll(cx))).await,
                Poll::Ready(Ok(Some(CheckpointRelease::Files)))
            ));
        }
        assert_eq!(object_deadline, Some(deadline));
        object_deadline = Some(Instant::now());
        assert!(matches!(
            wait_for_checkpoint(
                &pool,
                &ready,
                &mut stopping,
                false,
                true,
                true,
                &mut object_deadline
            )
            .await?,
            Some(CheckpointRelease::Deadline)
        ));

        for index in 1..8 {
            put(index)?;
        }
        assert!(matches!(
            wait_for_checkpoint(
                &pool,
                &ready,
                &mut stopping,
                false,
                true,
                true,
                &mut object_deadline
            )
            .await?,
            Some(CheckpointRelease::Full)
        ));
        pool.checkpoint_files_journal_with_objects(ObjectCheckpointSelection::Prefix)?;
        pool.drain(Duration::from_secs(3))?;
        Ok(())
    }

    async fn check_worker_roots(
        object_count: usize,
        expected_roots: u64,
        s3_due: bool,
    ) -> Result<()> {
        let dataset = DatasetId(7);
        let (_dir, pool, inode) = provisioned_pool(dataset)?;
        let file_error = |error| Error::Backend(Box::new(error));
        let files = pool.filesystem(dataset, false)?;
        let attrs = files.getattr(inode).map_err(file_error)?;
        let store = pool.raw_store();
        let before = store.generation()?;
        let (stop, stopping) = watch::channel(false);
        let mut worker = start_journal(pool.clone(), stopping, true)?;
        assert!(worker.is_some());

        // On this runtime the worker cannot run until both proofs are published.
        let file_body = [7; BLOCK_BYTES];
        assert_eq!(
            files
                .write_journal_checked(inode, attrs.generation, attrs.change, 0, &file_body)
                .map_err(file_error)?,
            Some(BLOCK_BYTES)
        );
        let objects = pool.user_objects();
        let object_body = [9; BLOCK_BYTES];
        let object = objects.put_object_bytes(
            dataset,
            "object",
            &object_body,
            ObjectCondition::Missing,
            &[],
        )?;
        for index in 1..object_count {
            objects.put_object_bytes(
                dataset,
                &format!("object-{index}"),
                &object_body,
                ObjectCondition::Missing,
                &[],
            )?;
        }
        assert!(pool.files_checkpoint_ready()?);
        assert_eq!(
            pool.object_journal_checkpoint_readiness()?,
            if object_count == 8 {
                CheckpointReadiness::Full
            } else {
                CheckpointReadiness::Partial
            }
        );
        assert_eq!(store.generation()?, before);
        if object_count == 1 {
            let deadline = if s3_due {
                Instant::now()
            } else {
                Instant::now() + Duration::from_secs(60)
            };
            assert_eq!(
                commit_files_checkpoint(&pool, true, Some(deadline))?,
                s3_due
            );
            assert_eq!(store.generation()?, before + 1);
            assert_eq!(
                pool.object_journal_checkpoint_readiness()?,
                if s3_due {
                    CheckpointReadiness::Empty
                } else {
                    CheckpointReadiness::Partial
                }
            );
        }

        let timeout = Duration::from_secs(3);
        tokio::time::timeout(timeout, async {
            while pool.files_checkpoint_ready()?
                || !matches!(
                    pool.object_journal_checkpoint_readiness()?,
                    CheckpointReadiness::Empty
                )
            {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            Ok::<_, Error>(())
        })
        .await
        .expect("worker did not checkpoint both approvals")?;
        assert_eq!(store.generation()?, before + expected_roots);
        assert_eq!(
            files.getattr(inode).map_err(file_error)?.change,
            attrs.change + 1
        );
        let mut data = [0; BLOCK_BYTES];
        assert_eq!(
            files.read(inode, 0, &mut data).map_err(file_error)?,
            BLOCK_BYTES
        );
        assert_eq!(data, file_body);
        assert_eq!(objects.head_object(dataset, "object")?, object);
        let mut data = Vec::new();
        objects.get_range(&object, 0, BLOCK_BYTES as u64, &mut data)?;
        assert_eq!(data, object_body);

        stop.send(true).unwrap();
        tokio::time::timeout(timeout, journal_exit(&mut worker))
            .await
            .expect("worker did not stop")?;
        pool.drain(timeout)?;
        Ok(())
    }
}
