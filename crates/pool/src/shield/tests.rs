use super::*;
use contracts::{security_shield::ShieldPolicy, shield::WriteObservation};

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

#[allow(clippy::too_many_arguments)]
fn obs<'a>(
    principal: &'a str,
    bucket: &'a str,
    key: &'a str,
    magic: &'a [u8],
    raw_bytes: u64,
    compressed_bytes: u64,
    is_overwrite_or_delete: bool,
    now_ms: u64,
) -> WriteObservation<'a> {
    WriteObservation {
        principal,
        bucket,
        key,
        magic,
        raw_bytes,
        compressed_bytes,
        is_overwrite_or_delete,
        now_ms,
    }
}

#[test]
fn whitelisted_and_false_positive_free_workloads_produce_zero_alerts() {
    let d1 = ShieldDetector::new(test_policy(8, 64 * 1024)).unwrap();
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
        assert!(
            d1.record_write(obs(
                "user:data-eng",
                "ml-lake",
                key,
                &[],
                128 * 1024,
                128 * 1024,
                false,
                1_000_000 + i as u64
            ))
            .is_none(),
            "false positive on {key}"
        );
    }
    let magics: &[&[u8]] = &[
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff\xe0",
        b"\x1f\x8b\x08\x00",
        b"\x28\xb5\x2f\xfd",
        b"PK\x03\x04",
        b"PAR1",
        b"\x00\x00\x00\x18ftypisom",
        b"7z\xbc\xaf\x27\x1c",
    ];
    for (i, magic) in magics.iter().enumerate() {
        assert!(
            d1.record_write(obs(
                "user:data-eng",
                "ml-lake",
                "blobs/no-extension-blob",
                magic,
                128 * 1024,
                128 * 1024,
                true,
                1_001_000 + i as u64
            ))
            .is_none()
        );
    }
    assert_eq!(d1.suspected_alerts_total(), 0);

    let d2 = ShieldDetector::new(test_policy(8, 256 * 1024)).unwrap();
    let backup_keys = [
        "restic/data/0a/0a1b2c3d4e5f60718293a4b5c6d7e8f9",
        "borg/chunks/chunk-0001.bin",
        "velero/backups/daily-20261128.enc",
        "vault/aes-archive-part.crypt",
    ];
    for i in 0..200u64 {
        assert!(
            d2.record_write(obs(
                "svc:restic",
                "backups",
                backup_keys[(i as usize) % backup_keys.len()],
                b"\x8f\x1a\xd3\x99",
                128 * 1024,
                128 * 1024,
                false,
                1_000_000 + i
            ))
            .is_none()
        );
    }
    for i in 0..100u64 {
        assert!(
            d2.record_write(obs(
                "user:editor",
                "workspace",
                &format!("docs/report-{i}.json"),
                b"{\"doc\":1}",
                128 * 1024,
                24 * 1024,
                true,
                2_000_000 + i
            ))
            .is_none()
        );
    }
    assert_eq!(d2.suspected_alerts_total(), 0);
}

#[test]
fn encrypted_rename_suffix_triggers_burst_cooldown_and_definite_chains() {
    let detector = ShieldDetector::new(test_policy(10, 512 * 1024)).unwrap();
    detector.set_pre_infection_generation(42);
    assert!(
        is_precompressed_format("photo.png", &[])
            && !is_precompressed_format("photo.png.locked", b"\x9e\x11\x22\x33")
    );

    let mut emitted = None;
    for i in 0..10u64 {
        let res = detector.record_write(obs(
            "user:mallory",
            "finance",
            &format!("finance/doc-{i}.csv.locked"),
            b"\xa7\x41\x99\x03",
            64 * 1024,
            64 * 1024,
            true,
            1_000_000 + i * 10,
        ));
        if i < 9 {
            assert!(res.is_none());
        } else {
            emitted = res;
        }
    }
    let alert = emitted.expect("expected ransomware alert on 10th burst write");
    assert_eq!(
        (
            alert.payload.principal_id.as_str(),
            alert.payload.bucket.as_str(),
            alert.payload.burst_ops,
            alert.payload.burst_bytes,
            alert.payload.observed_ratio_pct,
            alert.payload.pre_infection_generation,
            alert.payload.sample_keys.as_slice()
        ),
        (
            "user:mallory",
            "finance",
            10,
            10 * 64 * 1024,
            100,
            42,
            &["finance/doc-9.csv.locked".to_string()][..]
        )
    );

    for i in 10..20u64 {
        assert!(
            detector
                .record_write(obs(
                    "user:mallory",
                    "finance",
                    "finance/extra.locked",
                    b"\x01\x02\x03\x04",
                    64 * 1024,
                    64 * 1024,
                    true,
                    1_000_000 + i * 10
                ))
                .is_none()
        );
    }
    assert_eq!(detector.suspected_alerts_total(), 1);
    let mut second = None;
    for i in 0..10u64 {
        second = detector.record_write(obs(
            "user:mallory",
            "finance",
            "finance/wave2.enc",
            b"\x12\x34\x56\x78",
            64 * 1024,
            64 * 1024,
            true,
            1_035_000 + i * 10,
        ));
    }
    assert!(second.is_some() && detector.suspected_alerts_total() == 2);

    // Exemptions bypass until removed.
    let mut policy = test_policy(4, 128 * 1024);
    policy.exempt_principals = vec!["svc:vault-sync".into()];
    policy.exempt_buckets = vec!["quarantine-exempt-bucket".into()];
    let ex = ShieldDetector::new(policy).unwrap();
    for i in 0..20u64 {
        assert!(
            ex.record_write(obs(
                "svc:vault-sync",
                "finance",
                &format!("docs/item-{i}.csv.locked"),
                b"\x99\xaa\xbb\xcc",
                64 * 1024,
                64 * 1024,
                true,
                3_000_000 + i
            ))
            .is_none()
        );
        ex.record_delete(
            "user:other",
            "quarantine-exempt-bucket",
            &format!("orig-{i}.pdf"),
            3_000_100 + i,
        );
        assert!(
            ex.record_write(obs(
                "user:other",
                "quarantine-exempt-bucket",
                &format!("orig-{i}.pdf.locked"),
                b"\x99\xaa\xbb\xcc",
                64 * 1024,
                64 * 1024,
                false,
                3_000_200 + i
            ))
            .is_none()
        );
    }
    assert_eq!(ex.suspected_alerts_total(), 0);
    ex.update_policy(test_policy(4, 128 * 1024)).unwrap();
    let mut post_ex = None;
    for i in 0..4u64 {
        post_ex = ex.record_write(obs(
            "svc:vault-sync",
            "finance",
            &format!("docs/after-{i}.csv.locked"),
            b"\x99\xaa\xbb\xcc",
            64 * 1024,
            64 * 1024,
            true,
            3_010_000 + i,
        ));
    }
    assert!(post_ex.unwrap().payload.has_ransomware_signal());

    // Extension + ransom-note classification + delete->create chain + ransom-note escalation.
    for ext in [
        "a.pdf.LOCKED",
        "dir\\doc.Encrypted",
        "file.crypt",
        "file.crypted",
        "file.enc",
        "file.ransom",
    ] {
        assert!(is_ransomware_extension(ext));
    }
    assert!(!is_ransomware_extension("Cargo.lock") && !is_ransomware_extension("report.json"));
    for note in [
        "finance/README_DECRYPT.txt",
        "how_to_restore_files.html",
        "DECRYPT_INSTRUCTIONS.md",
        "RECOVER_FILES.txt",
        "RESTORE_FILES.txt",
        "YOUR_FILES_ARE_ENCRYPTED.txt",
    ] {
        assert!(is_ransom_note_key(note));
    }
    assert!(!is_ransom_note_key("README.md"));

    let d = ShieldDetector::new(test_policy(6, 256 * 1024)).unwrap();
    for i in 0..6u64 {
        d.record_delete(
            "user:mallory",
            "finance",
            &format!("a-{i}.pdf"),
            4_000_000 + i,
        );
    }
    let mut chain = None;
    for i in 0..6u64 {
        chain = d.record_write(obs(
            "user:mallory",
            "finance",
            &format!("a-{i}.pdf.LOCKED"),
            b"\x77\x88\x99\xaa",
            64 * 1024,
            64 * 1024,
            false,
            4_000_100 + i,
        ));
    }
    let chain = chain.unwrap();
    assert_eq!(
        (
            chain.payload.delete_ops,
            chain.payload.overwrite_ops,
            chain.payload.extension_mutated_ops,
            chain.payload.ransom_note_detected,
            chain.payload.has_ransomware_signal()
        ),
        (6, 0, 6, false, true)
    );

    let mut ov = None;
    for i in 0..6u64 {
        ov = d.record_write(obs(
            "user:evil2",
            "legal",
            &format!("contract-{i}.docx"),
            b"\x10\x20\x30\x40",
            64 * 1024,
            64 * 1024,
            true,
            4_100_000 + i,
        ));
    }
    let ov = ov.unwrap();
    assert_eq!(
        (ov.payload.overwrite_ops, ov.payload.has_ransomware_signal()),
        (6, false)
    );
    let esc = d
        .record_write(obs(
            "user:evil2",
            "legal",
            "legal/README_DECRYPT.txt",
            b"send bitcoin",
            512,
            256,
            false,
            4_100_050,
        ))
        .unwrap();
    assert!(esc.payload.ransom_note_detected && esc.payload.has_ransomware_signal());
}

#[test]
fn hot_path_100k_compressible_writes_zero_alerts_and_fast() {
    let detector = ShieldDetector::with_defaults();
    let mut none_count = 0u64;
    for i in 0..100_000u64 {
        assert!(
            detector
                .record_write(WriteObservation {
                    principal: "user:etl",
                    bucket: "logs",
                    key: "app/events.json",
                    magic: b"{\"ts\":1}",
                    raw_bytes: 65_536,
                    compressed_bytes: 12_000,
                    is_overwrite_or_delete: false,
                    now_ms: 1_000_000 + i,
                })
                .is_none()
        );
        none_count += 1;
    }
    assert_eq!(none_count, 100_000);
    assert_eq!(detector.suspected_alerts_total(), 0);
    assert_eq!(
        detector.active_slot_count(),
        0,
        "compressible hot-path writes must bypass slot allocation"
    );
}
