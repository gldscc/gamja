#![forbid(unsafe_code)]

use super::{aligned::is_aligned_ptr, *};
use crate::{
    Error, Limits, PAGE_BYTES, Result, Store,
    device::{Group, IoFile},
};
use std::io;

#[test]
fn aligned_types_and_pool_enforce_4kib_alignment_reuse_and_lease_accounting() -> Result<()> {
    let page = AlignedPage::zeroed();
    let pair = AlignedPair::from_pair(&[0x5A; PAGE_BYTES]);
    assert!(
        is_aligned_ptr(page.as_ptr())
            && page.len() == PAGE_BYTES
            && is_aligned_ptr(pair.as_ptr())
            && pair.len() == 2 * PAGE_BYTES
    );
    assert_eq!(
        pair.split_pages(),
        (&[0x5A; PAGE_BYTES], &[0x5A; PAGE_BYTES])
    );
    assert!(
        matches!(
            AlignedBuf::new_zeroed(0, None),
            Err(Error::InvalidArgument(_))
        ) && matches!(
            AlignedBuf::new_zeroed(512, None),
            Err(Error::InvalidArgument(_))
        )
    );

    let dir = tempfile::tempdir()?;
    let store = Store::new(
        Group::create_image(dir.path().join("lease.img"), 16 << 20)?,
        Limits {
            cache_bytes: 0,
            ..Limits::default()
        },
    )?;
    let baseline = store.budget_stats().used_bytes;
    let small_lease = store.reserve_memory(PAGE_BYTES)?;
    assert!(
        matches!(
            AlignedBuf::new_zeroed(2 * PAGE_BYTES, Some(small_lease)),
            Err(Error::InvalidArgument(_))
        ) && store.budget_stats().used_bytes == baseline
    );

    let mut buf = AlignedBuf::new_leased(&store, 4 * PAGE_BYTES)?;
    assert!(
        is_aligned_ptr(buf.as_ptr())
            && buf.len() == 4 * PAGE_BYTES
            && store.budget_stats().used_bytes == baseline + 4 * PAGE_BYTES
    );
    buf.set_len(2 * PAGE_BYTES)?;
    assert!(
        matches!(buf.set_len(123), Err(Error::InvalidArgument(_)))
            && matches!(buf.set_len(5 * PAGE_BYTES), Err(Error::InvalidArgument(_)))
    );
    drop(buf);
    assert_eq!(store.budget_stats().used_bytes, baseline);

    let pool = AlignedPool::new(2, 8 * PAGE_BYTES);
    assert_eq!(pool.cached_bytes(), 0);
    let mut b1 = pool.checkout(&store, 3 * PAGE_BYTES)?;
    let ptr1 = b1.as_ptr();
    b1.fill(0xAA);
    pool.checkin(b1);
    assert_eq!(pool.cached_bytes(), 3 * PAGE_BYTES);
    let b2 = pool.checkout(&store, PAGE_BYTES)?;
    assert_eq!(
        (b2.as_ptr(), b2.len(), b2.capacity()),
        (ptr1, PAGE_BYTES, 3 * PAGE_BYTES)
    );
    pool.checkin(b2);
    pool.checkin(pool.checkout(&store, 12 * PAGE_BYTES)?);
    assert_eq!(pool.cached_bytes(), 3 * PAGE_BYTES);
    pool.clear();
    assert_eq!(
        (pool.cached_bytes(), store.budget_stats().used_bytes),
        (0, baseline)
    );
    Ok(())
}

#[test]
fn direct_io_submit_batch_linked_ordering_validation_and_aligned_tear_rmw() -> Result<()> {
    verify_io_backend()?;
    let dir = tempfile::tempdir()?;
    let (path_a, path_b) = (dir.path().join("a.bin"), dir.path().join("b.bin"));
    let (fa, fb) = (
        open_device_file(&path_a, DirectOpenFlags::create_new())?,
        open_device_file(&path_b, DirectOpenFlags::create_new())?,
    );
    fa.set_len(8 * PAGE_BYTES as u64)?;
    fb.set_len(8 * PAGE_BYTES as u64)?;
    let (file_a, file_b) = (IoFile::new(fa), IoFile::new(fb));

    let (page_a, pair_b) = (
        AlignedPage::from_array([0x11; PAGE_BYTES]),
        AlignedPair::from_pair(&[0x22; PAGE_BYTES]),
    );
    let mut ops = [
        DirectOp::Write {
            file: &file_a,
            offset: 0,
            buf: page_a.as_slice(),
            link: true,
        },
        DirectOp::Fsync {
            file: &file_a,
            datasync: true,
            link: true,
        },
        DirectOp::Write {
            file: &file_b,
            offset: PAGE_BYTES as u64,
            buf: pair_b.as_slice(),
            link: true,
        },
        DirectOp::Fsync {
            file: &file_b,
            datasync: true,
            link: false,
        },
    ];
    let results = submit_batch(&mut ops)?;
    assert_eq!(results.len(), 4);
    results.check_exact(0, PAGE_BYTES)?;
    results.result(1)?;
    results.check_exact(2, 2 * PAGE_BYTES)?;
    results.result(3)?;

    let (mut read_a, mut read_b) = (AlignedPage::zeroed(), AlignedPair::zeroed());
    let read_res = submit_batch(&mut [
        DirectOp::Read {
            file: &file_a,
            offset: 0,
            buf: read_a.as_mut_slice(),
            link: false,
        },
        DirectOp::Read {
            file: &file_b,
            offset: PAGE_BYTES as u64,
            buf: read_b.as_mut_slice(),
            link: false,
        },
    ])?;
    read_res.check_exact(0, PAGE_BYTES)?;
    read_res.check_exact(1, 2 * PAGE_BYTES)?;
    assert!(read_a.as_slice() == page_a.as_slice() && read_b.as_slice() == pair_b.as_slice());

    tear_write(&file_a, 0, &[0xEE; 777])?;
    let mut after_tear = AlignedPage::zeroed();
    file_a.read_exact_at(after_tear.as_mut_slice(), 0)?;
    assert!(after_tear[..777] == [0xEE; 777] && after_tear[777..] == [0x11; PAGE_BYTES - 777]);

    file_a.write_all_at(b"hello-direct", PAGE_BYTES as u64 + 13)?;
    let mut unaligned = [0u8; 12];
    file_a.read_exact_at(&mut unaligned, PAGE_BYTES as u64 + 13)?;
    assert_eq!(&unaligned, b"hello-direct");

    for (offset, buf) in [(512, page_a.as_slice()), (0, &page_a.as_slice()[..512])] {
        assert_eq!(
            submit_batch(&mut [DirectOp::Write {
                file: &file_a,
                offset,
                buf,
                link: false
            }])
            .err()
            .map(|e| e.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
    }

    let (ro_file, marker) = (
        IoFile::new(open_device_file(&path_a, DirectOpenFlags::read_only())?),
        AlignedPage::from_array([0xDD; PAGE_BYTES]),
    );
    let fail_res = submit_batch(&mut [
        DirectOp::Write {
            file: &ro_file,
            offset: 0,
            buf: marker.as_slice(),
            link: true,
        },
        DirectOp::Write {
            file: &file_b,
            offset: 0,
            buf: marker.as_slice(),
            link: false,
        },
    ])?;
    assert!(fail_res.result(0).is_err() && fail_res.result(1).is_err());
    let mut check_b = AlignedPage::zeroed();
    file_b.read_exact_at(check_b.as_mut_slice(), 0)?;
    assert!(
        check_b.as_slice() == [0; PAGE_BYTES]
            && fast_sync_enabled()
                == std::env::var_os("GAMJA_TEST_FAST_SYNC").is_some_and(|v| v == "1")
    );

    #[cfg(not(target_os = "linux"))]
    {
        let mut pages: Vec<AlignedPage> = (0..4)
            .map(|i| {
                let mut p = AlignedPage::zeroed();
                p.as_mut_slice().fill((i + 0x30) as u8);
                p
            })
            .collect();
        let mut wops: Vec<_> = pages
            .iter()
            .enumerate()
            .map(|(i, p)| DirectOp::Write {
                file: &file_b,
                offset: (i * PAGE_BYTES) as u64,
                buf: p.as_slice(),
                link: false,
            })
            .collect();
        let wr = submit_batch(&mut wops)?;
        for i in 0..4 {
            wr.check_exact(i, PAGE_BYTES)?;
        }
        let (mut o2, mut o0, mut o3, mut o1) = (
            AlignedPage::zeroed(),
            AlignedPage::zeroed(),
            AlignedPage::zeroed(),
            AlignedPage::zeroed(),
        );
        let before = platform::fallback_batch_read_ops();
        let rr = submit_batch(&mut [
            DirectOp::Read {
                file: &file_b,
                offset: 2 * PAGE_BYTES as u64,
                buf: o2.as_mut_slice(),
                link: false,
            },
            DirectOp::Read {
                file: &file_b,
                offset: 0,
                buf: o0.as_mut_slice(),
                link: false,
            },
            DirectOp::Read {
                file: &file_b,
                offset: 3 * PAGE_BYTES as u64,
                buf: o3.as_mut_slice(),
                link: false,
            },
            DirectOp::Read {
                file: &file_b,
                offset: PAGE_BYTES as u64,
                buf: o1.as_mut_slice(),
                link: false,
            },
        ])?;
        for i in 0..4 {
            rr.check_exact(i, PAGE_BYTES)?;
        }
        assert_eq!(platform::fallback_batch_read_ops() - before, 1);
        for (out, src) in [&o0, &o1, &o2, &o3].into_iter().zip(pages.iter_mut()) {
            assert_eq!(out.as_slice(), src.as_slice());
        }
    }
    Ok(())
}
