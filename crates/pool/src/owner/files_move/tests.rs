use super::*;
use filesystem::model::{Kind, SetAttributes};

#[test]
fn cold_files_move_preserves_inode_slots_and_receipts_across_interruption() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = dir.path().join("files-a");
    let b = dir.path().join("files-b");
    let source = Pool::create_image(&a, 128 << 20, Limits::default())?;
    let target = Pool::create_image(&b, 128 << 20, Limits::default())?;
    let dataset = DatasetId(7);
    let files = source.filesystem(dataset, true)?;
    let identity = filesystem::read_export_identity(
        &kv::Database::raw(source.raw_store(), &namespace(dataset))?,
        dataset,
    )
    .map_err(files_error)?;
    let inode = files
        .create_node(
            1,
            "original",
            Kind::File,
            &SetAttributes {
                uid: Some(101),
                mode: Some(0o640),
                ..Default::default()
            },
            None,
        )
        .map_err(files_error)?;
    files.link(inode, 1, "alias").map_err(files_error)?;
    let offset = 2 * filesystem::BLOCK_BYTES as u64;
    files
        .write(inode, offset, b"durable sparse payload")
        .map_err(files_error)?;
    drop(files);

    let mut calls = 0;
    let stopped = source.move_files(&target, dataset, || {
        calls += 1;
        if calls == 2 {
            return Err(conflict("stop before publication"));
        }
        Ok(())
    });
    assert!(
        matches!(stopped, Err(Error::Conflict(message)) if message == "stop before publication")
    );
    assert!(source.filesystem(dataset, false).is_err());
    assert!(target.filesystem(dataset, true).is_err());
    drop((source, target));

    let source = Pool::open(&[a], Limits::default())?;
    let target = Pool::open(&[b], Limits::default())?;
    source.move_cow_files_to(&target, dataset)?;
    let actual = filesystem::read_export_identity(
        &kv::Database::raw(target.raw_store(), &namespace(dataset))?,
        dataset,
    )
    .map_err(files_error)?;
    assert_eq!(actual, identity);
    let files = target.filesystem(dataset, false)?;
    assert_eq!(files.lookup(1, "alias").map_err(files_error)?, inode);
    assert_eq!(files.lookup(1, "original").map_err(files_error)?, inode);
    let mut bytes = [0; 22];
    assert_eq!(
        files.read(inode, offset, &mut bytes).map_err(files_error)?,
        bytes.len()
    );
    assert_eq!(&bytes, b"durable sparse payload");
    files.read(inode, 0, &mut bytes).map_err(files_error)?;
    assert_eq!(bytes, [0; 22]);
    files
        .write(inode, offset, b"updated after cutover")
        .map_err(files_error)?;
    source.move_cow_files_to(&target, dataset)?;
    assert!(source.filesystem(dataset, false).is_err());
    Ok(())
}

#[test]
fn cold_files_move_includes_recovered_journal_approvals() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("journaled");
    let paths = std::slice::from_ref(&path);
    let limits = Limits::default();
    let source = Pool::create_image(&path, 128 << 20, limits.clone())?;
    let target = Pool::create_image(dir.path().join("cow"), 128 << 20, limits.clone())?;
    let dataset = DatasetId(7);
    let files = source.filesystem(dataset, true)?;
    let inode = files
        .create_node(1, "journaled", Kind::File, &Default::default(), None)
        .map_err(files_error)?;
    let payload = [19; filesystem::BLOCK_BYTES];
    files
        .write(inode, 0, &[3; filesystem::BLOCK_BYTES])
        .map_err(files_error)?;
    drop((files, source));
    Pool::provision_files_journal(paths, limits.clone(), dataset)?;
    Pool::approve_files_overwrite(paths, limits.clone(), inode, 0, &payload)?;
    let source = Pool::open(paths, limits)?;
    source.move_cow_files_to(&target, dataset)?;
    let mut result = [0; filesystem::BLOCK_BYTES];
    target
        .filesystem(dataset, false)?
        .read(inode, 0, &mut result)
        .map_err(files_error)?;
    assert_eq!(payload, result);
    Ok(())
}
