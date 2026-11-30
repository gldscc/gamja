use super::*;
use contracts::{security_shield::ShieldPolicy, shield::WriteObservation};
use std::time::Instant;

fn test_policy(min_burst_ops: u32, min_burst_bytes: u64) -> ShieldPolicy {
    ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops,
        min_burst_bytes,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: Vec::new(),
        exempt_buckets: Vec::new(),
    }
}

#[test]
fn whitelisted_precompressed_formats_produce_zero_false_positives() {
    let policy = test_policy(8, 64 * 1024);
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
        let alert = detector.record_write(WriteObservation {
            principal: "user:data-eng",
            bucket: "ml-lake",
            key,
            magic: &[],
            raw_bytes: 128 * 1024,
            compressed_bytes: 128 * 1024,
            is_overwrite_or_delete: false,
            now_ms: 1_000_000 + i as u64,
        });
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
        let alert = detector.record_write(WriteObservation {
            principal: "user:data-eng",
            bucket: "ml-lake",
            key: "blobs/no-extension-blob",
            magic,
            raw_bytes: 128 * 1024,
            compressed_bytes: 128 * 1024,
            is_overwrite_or_delete: true,
            now_ms: 1_001_000 + i as u64,
        });
        assert!(alert.is_none(), "false positive on magic sample {i}");
    }
    assert_eq!(detector.suspected_alerts_total(), 0);
}

#[test]
fn encrypted_rename_suffix_is_not_whitelisted_and_triggers_burst_with_cooldown() {
    let policy = test_policy(10, 512 * 1024);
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
        let res = detector.record_write(WriteObservation {
            principal: "user:mallory",
            bucket: "finance",
            key: &key,
            magic: b"\xa7\x41\x99\x03",
            raw_bytes: 64 * 1024,
            compressed_bytes: 64 * 1024,
            is_overwrite_or_delete: true,
            now_ms: 1_000_000 + i * 10,
        });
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
                .record_write(WriteObservation {
                    principal: "user:mallory",
                    bucket: "finance",
                    key: "finance/extra.locked",
                    magic: b"\x01\x02\x03\x04",
                    raw_bytes: 64 * 1024,
                    compressed_bytes: 64 * 1024,
                    is_overwrite_or_delete: true,
                    now_ms: 1_000_000 + i * 10,
                })
                .is_none()
        );
    }
    assert_eq!(detector.suspected_alerts_total(), 1);

    // After window_secs elapses, a fresh burst emits again.
    let mut second_alert = None;
    for i in 0..10 {
        second_alert = detector.record_write(WriteObservation {
            principal: "user:mallory",
            bucket: "finance",
            key: "finance/wave2.enc",
            magic: b"\x12\x34\x56\x78",
            raw_bytes: 64 * 1024,
            compressed_bytes: 64 * 1024,
            is_overwrite_or_delete: true,
            now_ms: 1_035_000 + i * 10,
        });
    }
    assert!(second_alert.is_some());
    assert_eq!(detector.suspected_alerts_total(), 2);
}

#[test]
fn hot_path_100k_compressible_writes_zero_alerts_and_fast() {
    let detector = ShieldDetector::with_defaults();
    let start = Instant::now();
    for i in 0..100_000u64 {
        let alert = detector.record_write(WriteObservation {
            principal: "user:etl",
            bucket: "logs",
            key: "app/events.json",
            magic: b"{\"ts\":1}",
            raw_bytes: 65_536,
            compressed_bytes: 12_000,
            is_overwrite_or_delete: false,
            now_ms: 1_000_000 + i,
        });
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

#[test]
fn bulk_new_encrypted_creates_restic_aes_yield_zero_false_positives() {
    let detector = ShieldDetector::new(test_policy(8, 256 * 1024)).unwrap();

    let keys = [
        "restic/data/0a/0a1b2c3d4e5f60718293a4b5c6d7e8f9",
        "borg/chunks/chunk-0001.bin",
        "velero/backups/daily-20261128.enc",
        "vault/aes-archive-part.crypt",
    ];
    for i in 0..200u64 {
        let key = keys[(i as usize) % keys.len()];
        let alert = detector.record_write(WriteObservation {
            principal: "svc:restic",
            bucket: "backups",
            key,
            magic: b"\x8f\x1a\xd3\x99",
            raw_bytes: 128 * 1024,
            compressed_bytes: 128 * 1024,
            is_overwrite_or_delete: false,
            now_ms: 1_000_000 + i,
        });
        assert!(
            alert.is_none(),
            "pure new encrypted Create must never trigger alert for {key}"
        );
    }
    assert_eq!(detector.suspected_alerts_total(), 0);
}

#[test]
fn normal_compressible_document_and_json_overwrites_yield_zero_alerts() {
    let detector = ShieldDetector::new(test_policy(8, 256 * 1024)).unwrap();

    for i in 0..100u64 {
        let alert = detector.record_write(WriteObservation {
            principal: "user:editor",
            bucket: "workspace",
            key: &format!("docs/report-{i}.json"),
            magic: b"{\"doc\":1}",
            raw_bytes: 128 * 1024,
            compressed_bytes: 24 * 1024,
            is_overwrite_or_delete: true,
            now_ms: 2_000_000 + i,
        });
        assert!(alert.is_none());
    }
    assert_eq!(detector.suspected_alerts_total(), 0);
}

#[test]
fn exempt_principals_and_buckets_bypass_even_ransomware_like_bursts() {
    let mut policy = test_policy(4, 128 * 1024);
    policy.exempt_principals = vec!["svc:vault-sync".into()];
    policy.exempt_buckets = vec!["quarantine-exempt-bucket".into()];
    let detector = ShieldDetector::new(policy).unwrap();

    for i in 0..20u64 {
        assert!(
            detector
                .record_write(WriteObservation {
                    principal: "svc:vault-sync",
                    bucket: "finance",
                    key: &format!("docs/item-{i}.csv.locked"),
                    magic: b"\x99\xaa\xbb\xcc",
                    raw_bytes: 64 * 1024,
                    compressed_bytes: 64 * 1024,
                    is_overwrite_or_delete: true,
                    now_ms: 3_000_000 + i,
                })
                .is_none()
        );
        detector.record_delete(
            "user:other",
            "quarantine-exempt-bucket",
            &format!("orig-{i}.pdf"),
            3_000_100 + i,
        );
        assert!(
            detector
                .record_write(WriteObservation {
                    principal: "user:other",
                    bucket: "quarantine-exempt-bucket",
                    key: &format!("orig-{i}.pdf.locked"),
                    magic: b"\x99\xaa\xbb\xcc",
                    raw_bytes: 64 * 1024,
                    compressed_bytes: 64 * 1024,
                    is_overwrite_or_delete: false,
                    now_ms: 3_000_200 + i,
                })
                .is_none()
        );
    }
    assert_eq!(detector.suspected_alerts_total(), 0);

    // Removing exemptions re-enables detection immediately.
    detector.update_policy(test_policy(4, 128 * 1024)).unwrap();
    let mut alert = None;
    for i in 0..4u64 {
        alert = detector.record_write(WriteObservation {
            principal: "svc:vault-sync",
            bucket: "finance",
            key: &format!("docs/after-{i}.csv.locked"),
            magic: b"\x99\xaa\xbb\xcc",
            raw_bytes: 64 * 1024,
            compressed_bytes: 64 * 1024,
            is_overwrite_or_delete: true,
            now_ms: 3_010_000 + i,
        });
    }
    let alert = alert.expect("non-exempt burst must emit alert");
    assert!(alert.has_definite_ransomware_signal());
}

#[test]
fn definite_ransomware_delete_chain_plus_locked_and_ransom_note_detection() {
    assert!(is_ransomware_extension("a.pdf.LOCKED"));
    assert!(is_ransomware_extension("dir\\doc.Encrypted"));
    assert!(is_ransomware_extension("file.crypt"));
    assert!(is_ransomware_extension("file.crypted"));
    assert!(is_ransomware_extension("file.enc"));
    assert!(is_ransomware_extension("file.ransom"));
    assert!(!is_ransomware_extension("Cargo.lock"));
    assert!(!is_ransomware_extension("report.json"));

    assert!(is_ransom_note_key("finance/README_DECRYPT.txt"));
    assert!(is_ransom_note_key("how_to_restore_files.html"));
    assert!(is_ransom_note_key("DECRYPT_INSTRUCTIONS.md"));
    assert!(is_ransom_note_key("RECOVER_FILES.txt"));
    assert!(is_ransom_note_key("RESTORE_FILES.txt"));
    assert!(is_ransom_note_key("YOUR_FILES_ARE_ENCRYPTED.txt"));
    assert!(!is_ransom_note_key("README.md"));

    // Case A: DELETE a.pdf -> Create a.pdf.locked chain in same (principal, bucket) slot.
    let detector = ShieldDetector::new(test_policy(6, 256 * 1024)).unwrap();
    for i in 0..6u64 {
        detector.record_delete(
            "user:mallory",
            "finance",
            &format!("a-{i}.pdf"),
            4_000_000 + i,
        );
    }
    let mut alert = None;
    for i in 0..6u64 {
        alert = detector.record_write(WriteObservation {
            principal: "user:mallory",
            bucket: "finance",
            key: &format!("a-{i}.pdf.LOCKED"),
            magic: b"\x77\x88\x99\xaa",
            raw_bytes: 64 * 1024,
            compressed_bytes: 64 * 1024,
            is_overwrite_or_delete: false,
            now_ms: 4_000_100 + i,
        });
    }
    let alert = alert.expect("delete + .locked create chain must emit alert");
    assert_eq!(alert.delete_ops, 6);
    assert_eq!(alert.overwrite_ops, 0);
    assert_eq!(alert.extension_mutated_ops, 6);
    assert!(!alert.ransom_note_detected);
    assert!(alert.has_definite_ransomware_signal());

    // Case B: Overwrite burst followed by compressible ransom note escalates with ransom_note_detected.
    let mut first = None;
    for i in 0..6u64 {
        first = detector.record_write(WriteObservation {
            principal: "user:evil2",
            bucket: "legal",
            key: &format!("contract-{i}.docx"),
            magic: b"\x10\x20\x30\x40",
            raw_bytes: 64 * 1024,
            compressed_bytes: 64 * 1024,
            is_overwrite_or_delete: true,
            now_ms: 4_100_000 + i,
        });
    }
    let first = first.expect("overwrite burst emits initial alert");
    assert_eq!(first.overwrite_ops, 6);
    assert!(!first.has_definite_ransomware_signal());

    let escalated = detector
        .record_write(WriteObservation {
            principal: "user:evil2",
            bucket: "legal",
            key: "legal/README_DECRYPT.txt",
            magic: b"send bitcoin",
            raw_bytes: 512,
            compressed_bytes: 256,
            is_overwrite_or_delete: false,
            now_ms: 4_100_050,
        })
        .expect("ransom note must escalate to definite ransomware alert");
    assert!(escalated.ransom_note_detected);
    assert!(escalated.has_definite_ransomware_signal());
}
