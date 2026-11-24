use super::*;
use std::{sync::mpsc, thread, time::Duration};
use volume::{
    Limits,
    journal::{
        Shard,
        approval::{ApprovalJournal, BatchOutcomes, BatchRecord, Executor, Work},
    },
};

const BUCKET: DatasetId = DatasetId(35);

fn put(
    pool: &Pool,
    key: &str,
    condition: ObjectCondition,
    byte: u8,
) -> Result<(Footprint, Mutation)> {
    let request = Request::new(pool, BUCKET, key.into(), condition, vec![byte])?;
    let footprint = request.footprint();
    let body = Bytes::from(vec![byte; 64 * 1024]);
    Ok((footprint, request.prepare(pool, &body)?))
}

#[test]
fn exact_key_orders_conditions_without_holding_another_key_and_recovers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("pool");
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let pool = Pool::create_image(&image, 128 << 20, Limits::default())?;
    let view = View::new(pool.store.clone())?;
    let journal = ApprovalJournal::recover(
        [
            Shard::create_segmented(&a, pool.store.clone(), 2)?,
            Shard::create_segmented(&b, pool.store.clone(), 3)?,
        ],
        |_, _, _| unreachable!("new journal"),
    )?;
    let executor = Executor::<Footprint, Mutation, 4>::new(journal)?;
    let (footprint, first) = put(&pool, "exact", ObjectCondition::Missing, 31)?;
    let original = executor.register(footprint)?;
    executor.prepared(original, first)?;
    let (footprint, stale) = put(&pool, "exact", ObjectCondition::Missing, 32)?;
    let conflict = executor.register(footprint)?;
    executor.prepared(conflict, stale)?;
    let writer = pool.store.begin_write()?;
    let approve_s3 = |pool: &Pool,
                      view: &View,
                      work: Work<'_, Mutation>,
                      epoch: &mut dyn FnMut() -> Result<u64>|
     -> BatchOutcomes<ObjectInfo> {
        let Work::Mutations(items, publication) = work else {
            unreachable!()
        };
        assert_eq!(items.len(), 1);
        let (receipt, mutation) = items.into_iter().next().unwrap();
        let outcome = match mutation.prepare_batch(pool, view, &publication, 0, epoch) {
            Ok((mut stage, mut ctx)) => {
                let (epoch, encoded, descriptor, iter) = stage.batch_parts();
                let frames: Vec<&[u8]> = iter.collect();
                let mut records = [BatchRecord {
                    batch_index: 0,
                    epoch,
                    encoded,
                    descriptor,
                    frames: &frames,
                }];
                match publication.commit_batch(&mut records, |_, payload, record| {
                    ctx.project(view, payload, record)
                }) {
                    Ok(_) => ctx.take_object(),
                    Err(err) => Err(err),
                }
            }
            Err(err) => Err(err),
        };
        BatchOutcomes::single((receipt, outcome))
    };
    thread::scope(|scope| -> Result<()> {
        let (checking, staged) = mpsc::channel();
        let (resume, released) = mpsc::channel();
        let executor = &executor;
        let pool = &pool;
        let view = &view;
        let blocked = scope.spawn(move || {
            executor.dispatch_batch(Duration::ZERO, |work| {
                let mut epoch = || {
                    checking.send(()).unwrap();
                    released.recv_timeout(Duration::from_secs(3)).unwrap();
                    Ok(8)
                };
                let outcomes = approve_s3(pool, view, work, &mut epoch);
                assert_eq!(outcomes[0].0, original);
                outcomes
            })
        });
        staged.recv_timeout(Duration::from_secs(3)).unwrap();
        let (footprint, second) = put(pool, "exact/other", ObjectCondition::Missing, 33)?;
        let independent = executor.register(footprint)?;
        executor.prepared(independent, second)?;
        let run = |work: Work<'_, Mutation>| {
            let mut epoch = || Ok(8);
            approve_s3(pool, view, work, &mut epoch)
        };
        let (receipt, outcome) = executor
            .dispatch_batch(Duration::ZERO, run)?
            .expect("independent S3 key must reach ACK")
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(receipt, independent);
        assert_eq!(outcome?.key, "exact/other");
        assert!(executor.dispatch_batch(Duration::ZERO, run)?.is_none());
        resume.send(()).unwrap();
        let (_, outcome) = blocked
            .join()
            .unwrap()?
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(outcome?.application_metadata, [31]);
        let (receipt, outcome) = executor
            .dispatch_batch(Duration::ZERO, run)?
            .unwrap()
            .into_iter()
            .next()
            .unwrap();
        assert_eq!(receipt, conflict);
        assert!(matches!(outcome, Err(Error::Conflict(_))));
        Ok(())
    })?;
    writer.abort()?;

    let mut body = Vec::new();
    let original = view.copy(&pool, BUCKET, "exact", &mut body)?;
    assert_eq!(body, vec![31; 64 * 1024]);
    let (footprint, replace) = put(
        &pool,
        "exact",
        ObjectCondition::Version(original.version),
        34,
    )?;
    let receipt = executor.register(footprint)?;
    executor.prepared(receipt, replace)?;
    let (_, outcome) = executor
        .dispatch_batch(Duration::ZERO, |work| {
            let mut epoch = || Ok(8);
            approve_s3(&pool, &view, work, &mut epoch)
        })?
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let updated = outcome?;
    assert_ne!(original.version, updated.version);
    assert_eq!(updated.generation, 2);

    let cut = executor.checkpoint_prepared(
        2,
        |_| Ok(()),
        |_, tx, payload, record, decision| checkpoint(tx, &pool, payload, record, decision),
        |cut| view.retire(cut),
    )?;
    assert_eq!(cut.count(), 2);
    drop((executor, view, pool));

    let pool = Pool::open(&[image], Limits::default())?;
    let view = View::new(pool.store.clone())?;
    let journal = ApprovalJournal::recover(
        [
            Shard::open(&a, pool.store.clone(), 2)?,
            Shard::open(&b, pool.store.clone(), 3)?,
        ],
        |payload, record, decision| view.project(payload, record, decision),
    )?;
    let executor = Executor::<Footprint, Mutation, 4>::new(journal)?;
    assert_eq!(view.head(&pool, BUCKET, "exact")?.version, updated.version);
    let mut body = Vec::new();
    assert_eq!(
        view.copy(&pool, BUCKET, "exact/other", &mut body)?
            .application_metadata,
        [33]
    );
    assert_eq!(body, vec![33; 64 * 1024]);

    let cut = executor.checkpoint_prepared(
        1,
        |_| Ok(()),
        |_, tx, payload, record, decision| checkpoint(tx, &pool, payload, record, decision),
        |cut| view.retire(cut),
    )?;
    assert_eq!(cut.count(), 1);
    body.clear();
    assert_eq!(view.copy(&pool, BUCKET, "exact", &mut body)?, updated);
    assert_eq!(body, vec![34; 64 * 1024]);
    Ok(())
}
