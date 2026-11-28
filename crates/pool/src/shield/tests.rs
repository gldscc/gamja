use super::*;
use std::time::Instant;

#[test]
fn whitelisted_precompressed_formats_produce_zero_false_positives() {
    let policy = ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 8,
        min_burst_bytes: 64 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
    };
    let detector = ShieldDetector::new(policy).unwrap();

    let ext_keys = [
        "dataset/train-000.parquet",
        "images/cat.png",
        "images/photo.JPG",
        "backups/dump.zst",
        "models/llama.safetensors",
        "media/clip.mp4",
        "archive/bundle.tar.gz",
        "archive/pack.7z",
        "tables/part.orc",
        "bin/module.wasm",
    ];
    for i in 0..200 {
        let key = ext_keys[i % ext_keys.len()];
        let alert = detector.record_write(
            "user:data-eng",
            "ml-lake",
            key,
            &[],
            128 * 1024,
            128 * 1024,
            false,
            1_000_000 + i as u64,
        );
        assert!(alert.is_none(), "false positive on {key}");
    }

    let magic_samples: &[&[u8]] = &[
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff\xe0",
        b"\x1f\x8b\x08\x00",
        b"\x28\xb5\x2f\xfd",
        b"PK\x03\x04",
        b"PAR1",
        b"\x00\x00\x00\x18ftypisom",
        b"7z\xbc\xaf\x27\x1c",
    ];
    for (i, magic) in magic_samples.iter().enumerate() {
        let alert = detector.record_write(
            "user:data-eng",
            "ml-lake",
            "blobs/no-extension-blob",
            magic,
            128 * 1024,
            128 * 1024,
            true,
            1_001_000 + i as u64,
        );
        assert!(alert.is_none(), "false positive on magic sample {i}");
    }
    assert_eq!(detector.suspected_alerts_total(), 0);
}

#[test]
fn encrypted_rename_suffix_is_not_whitelisted_and_triggers_burst_with_cooldown() {
    let policy = ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 10,
        min_burst_bytes: 512 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
    };
    let detector = ShieldDetector::new(policy).unwrap();
    detector.set_pre_infection_generation(42);

    assert!(is_precompressed_format("photo.png", &[]));
    assert!(!is_precompressed_format(
        "photo.png.locked",
        b"\x9e\x11\x22\x33"
    ));

    let mut emitted = None;
    for i in 0..10 {
        let key = format!("finance/doc-{i}.csv.locked");
        let res = detector.record_write(
            "user:mallory",
            "finance",
            &key,
            b"\xa7\x41\x99\x03",
            64 * 1024,
            64 * 1024,
            true,
            1_000_000 + i * 10,
        );
        if i < 9 {
            assert!(res.is_none());
        } else {
            emitted = res;
        }
    }

    let alert = emitted.expect("expected ransomware alert on 10th burst write");
    assert_eq!(alert.principal_id, "user:mallory");
    assert_eq!(alert.bucket, "finance");
    assert_eq!(alert.burst_ops, 10);
    assert_eq!(alert.burst_bytes, 10 * 64 * 1024);
    assert_eq!(alert.observed_ratio_pct, 100);
    assert_eq!(alert.pre_infection_generation, 42);
    assert_eq!(alert.sample_keys, vec!["finance/doc-9.csv.locked"]);

    // Subsequent writes inside cooldown window are suppressed.
    for i in 10..20 {
        assert!(
            detector
                .record_write(
                    "user:mallory",
                    "finance",
                    "finance/extra.locked",
                    b"\x01\x02\x03\x04",
                    64 * 1024,
                    64 * 1024,
                    true,
                    1_000_000 + i * 10,
                )
                .is_none()
        );
    }
    assert_eq!(detector.suspected_alerts_total(), 1);

    // After window_secs elapses, a fresh burst emits again.
    let mut second_alert = None;
    for i in 0..10 {
        second_alert = detector.record_write(
            "user:mallory",
            "finance",
            "finance/wave2.enc",
            b"\x12\x34\x56\x78",
            64 * 1024,
            64 * 1024,
            true,
            1_035_000 + i * 10,
        );
    }
    assert!(second_alert.is_some());
    assert_eq!(detector.suspected_alerts_total(), 2);
}

#[test]
fn hot_path_100k_compressible_writes_zero_alerts_and_fast() {
    let detector = ShieldDetector::with_defaults();
    let start = Instant::now();
    for i in 0..100_000u64 {
        let alert = detector.record_write(
            "user:etl",
            "logs",
            "app/events.json",
            b"{\"ts\":1}",
            65_536,
            12_000,
            false,
            1_000_000 + i,
        );
        assert!(alert.is_none());
    }
    let elapsed = start.elapsed();
    assert_eq!(detector.suspected_alerts_total(), 0);
    // Even in unoptimized debug test builds, 100k zero-alloc checks finish well under 500ms.
    assert!(
        elapsed.as_millis() < 500,
        "100k hot-path checks took too long: {elapsed:?}"
    );
}
