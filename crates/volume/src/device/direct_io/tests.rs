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
    assert!(is_aligned_ptr(page.as_ptr()) && page.len() == PAGE_BYTES);
    let pair = AlignedPair::from_pair(&[0x5A; PAGE_BYTES]);
    assert!(is_aligned_ptr(pair.as_ptr()) && pair.len() == 2 * PAGE_BYTES);
    assert_eq!(
        pair.split_pages(),
        (&[0x5A; PAGE_BYTES], &[0x5A; PAGE_BYTES])
    );
    assert!(matches!(
        AlignedBuf::new_zeroed(0, None),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        AlignedBuf::new_zeroed(512, None),
        Err(Error::InvalidArgument(_))
    ));

    let dir = tempfile::tempdir()?;
    let store = Store::new(
        Group::create_image(dir.path().join("lease.img"), 8 << 20)?,
        Limits {
            cache_bytes: 0,
            ..Limits::default()
        },
    )?;
    let baseline = store.budget_stats().used_bytes;
    let small_lease = store.reserve_memory(PAGE_BYTES)?;
    assert!(matches!(
        AlignedBuf::new_zeroed(2 * PAGE_BYTES, Some(small_lease)),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(store.budget_stats().used_bytes, baseline);

    let mut buf = AlignedBuf::new_leased(&store, 4 * PAGE_BYTES)?;
    assert!(is_aligned_ptr(buf.as_ptr()) && buf.len() == 4 * PAGE_BYTES);
    assert_eq!(store.budget_stats().used_bytes, baseline + 4 * PAGE_BYTES);
    buf.set_len(2 * PAGE_BYTES)?;
    assert!(matches!(buf.set_len(123), Err(Error::InvalidArgument(_))));
    assert!(matches!(
        buf.set_len(5 * PAGE_BYTES),
        Err(Error::InvalidArgument(_))
    ));
    drop(buf);
    assert_eq!(store.budget_stats().used_bytes, baseline);

    // AlignedPool lazily allocates, reuses pooled buffers, drops oversized checkins, and releases leases on clear.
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
    let big = pool.checkout(&store, 12 * PAGE_BYTES)?;
    pool.checkin(big);
    assert_eq!(pool.cached_bytes(), 3 * PAGE_BYTES);
    pool.clear();
    assert_eq!(pool.cached_bytes(), 0);
    assert_eq!(store.budget_stats().used_bytes, baseline);
    Ok(())
}

#[test]
fn direct_io_submit_batch_linked_ordering_validation_and_aligned_tear_rmw() -> Result<()> {
    verify_io_backend()?;
    let dir = tempfile::tempdir()?;
    let path_a = dir.path().join("a.bin");
    let path_b = dir.path().join("b.bin");
    let fa = open_device_file(&path_a, DirectOpenFlags::create_new())?;
    fa.set_len(8 * PAGE_BYTES as u64)?;
    let fb = open_device_file(&path_b, DirectOpenFlags::create_new())?;
    fb.set_len(8 * PAGE_BYTES as u64)?;
    let file_a = IoFile::new(fa);
    let file_b = IoFile::new(fb);

    let page_a = AlignedPage::from_array([0x11; PAGE_BYTES]);
    let pair_b = AlignedPair::from_pair(&[0x22; PAGE_BYTES]);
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

    let mut read_a = AlignedPage::zeroed();
    let mut read_b = AlignedPair::zeroed();
    let mut read_ops = [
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
    ];
    let read_res = submit_batch(&mut read_ops)?;
    read_res.check_exact(0, PAGE_BYTES)?;
    read_res.check_exact(1, 2 * PAGE_BYTES)?;
    assert_eq!(read_a.as_slice(), page_a.as_slice());
    assert_eq!(read_b.as_slice(), pair_b.as_slice());

    let torn_prefix = [0xEE; 777];
    tear_write(&file_a, 0, &torn_prefix)?;
    let mut after_tear = AlignedPage::zeroed();
    file_a.read_exact_at(after_tear.as_mut_slice(), 0)?;
    assert_eq!(&after_tear[..777], &torn_prefix);
    assert_eq!(&after_tear[777..], &[0x11; PAGE_BYTES - 777]);

    file_a.write_all_at(b"hello-direct", PAGE_BYTES as u64 + 13)?;
    let mut unaligned = [0u8; 12];
    file_a.read_exact_at(&mut unaligned, PAGE_BYTES as u64 + 13)?;
    assert_eq!(&unaligned, b"hello-direct");

    let mut bad_ops = [DirectOp::Write {
        file: &file_a,
        offset: 512,
        buf: page_a.as_slice(),
        link: false,
    }];
    assert_eq!(
        submit_batch(&mut bad_ops).err().map(|e| e.kind()),
        Some(io::ErrorKind::InvalidInput)
    );
    let mut bad_len = [DirectOp::Write {
        file: &file_a,
        offset: 0,
        buf: &page_a.as_slice()[..512],
        link: false,
    }];
    assert_eq!(
        submit_batch(&mut bad_len).err().map(|e| e.kind()),
        Some(io::ErrorKind::InvalidInput)
    );

    let ro_file = IoFile::new(open_device_file(&path_a, DirectOpenFlags::read_only())?);
    let marker = AlignedPage::from_array([0xDD; PAGE_BYTES]);
    let mut linked_fail = [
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
    ];
    let fail_res = submit_batch(&mut linked_fail)?;
    assert!(fail_res.result(0).is_err());
    assert!(fail_res.result(1).is_err());
    let mut check_b = AlignedPage::zeroed();
    file_b.read_exact_at(check_b.as_mut_slice(), 0)?;
    assert_eq!(check_b.as_slice(), &[0; PAGE_BYTES]);
    assert_eq!(
        fast_sync_enabled(),
        std::env::var_os("GAMJA_TEST_FAST_SYNC").is_some_and(|v| v == "1")
    );

    #[cfg(not(target_os = "linux"))]
    {
        // Adjacent/overlapping unlinked DirectOp::Read ops coalesce and scatter back in request order.
        let mut p0 = AlignedPage::zeroed();
        let mut p1 = AlignedPage::zeroed();
        let mut p2 = AlignedPage::zeroed();
        let mut p3 = AlignedPage::zeroed();
        for (idx, p) in [&mut p0, &mut p1, &mut p2, &mut p3].into_iter().enumerate() {
            p.as_mut_slice().fill((idx + 0x30) as u8);
        }
        let mut write_ops = [
            DirectOp::Write {
                file: &file_b,
                offset: 0,
                buf: p0.as_slice(),
                link: false,
            },
            DirectOp::Write {
                file: &file_b,
                offset: PAGE_BYTES as u64,
                buf: p1.as_slice(),
                link: false,
            },
            DirectOp::Write {
                file: &file_b,
                offset: 2 * PAGE_BYTES as u64,
                buf: p2.as_slice(),
                link: false,
            },
            DirectOp::Write {
                file: &file_b,
                offset: 3 * PAGE_BYTES as u64,
                buf: p3.as_slice(),
                link: false,
            },
        ];
        let wr = submit_batch(&mut write_ops)?;
        for i in 0..4 {
            wr.check_exact(i, PAGE_BYTES)?;
        }
        let mut o2 = AlignedPage::zeroed();
        let mut o0 = AlignedPage::zeroed();
        let mut o3 = AlignedPage::zeroed();
        let mut o1 = AlignedPage::zeroed();
        let before = platform::fallback_batch_read_ops();
        let mut coalesced_reads = [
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
        ];
        let rr = submit_batch(&mut coalesced_reads)?;
        for i in 0..4 {
            rr.check_exact(i, PAGE_BYTES)?;
        }
        assert_eq!(platform::fallback_batch_read_ops() - before, 1);
        assert_eq!(o0.as_slice(), p0.as_slice());
        assert_eq!(o1.as_slice(), p1.as_slice());
        assert_eq!(o2.as_slice(), p2.as_slice());
        assert_eq!(o3.as_slice(), p3.as_slice());
    }
    Ok(())
}
