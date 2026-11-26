use super::*;
use crate::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};

#[test]
fn audit_hash_chain_detects_tampering_and_gaps() -> Result<()> {
    let mut e1 = AuditEntry {
        seq: 1,
        timestamp_ms: 1_700_000_000_000,
        actor: "admin".into(),
        actor_role: PeerRole::CliAdmin,
        action: "join_token_issue".into(),
        target: "agent-1".into(),
        confirmation_digest: Some("abc123".into()),
        outcome: "ok".into(),
        detail: "issued".into(),
        prev_hash: [0; 32],
        entry_hash: [0; 32],
    };
    e1.entry_hash = e1.compute_hash();

    let mut e2 = AuditEntry {
        seq: 2,
        timestamp_ms: 1_700_000_001_000,
        actor: "console-1".into(),
        actor_role: PeerRole::Console,
        action: "gc_trigger".into(),
        target: "agent-1".into(),
        confirmation_digest: Some("def456".into()),
        outcome: "ok".into(),
        detail: "reclaimed 64MiB".into(),
        prev_hash: e1.entry_hash,
        entry_hash: [0; 32],
    };
    e2.entry_hash = e2.compute_hash();

    verify_audit_chain(&[e1.clone(), e2.clone()], Some([0; 32]))?;

    // Tamper detail byte -> Corruption.
    let mut tampered = e2.clone();
    tampered.detail = "reclaimed 0MiB".into();
    assert!(matches!(
        verify_audit_chain(&[e1.clone(), tampered], Some([0; 32])),
        Err(Error::Corruption(_))
    ));

    // Sequence gap -> Corruption.
    let mut gap = e2.clone();
    gap.seq = 3;
    gap.entry_hash = gap.compute_hash();
    assert!(matches!(
        verify_audit_chain(&[e1.clone(), gap], Some([0; 32])),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn controller_dto_validation_enforces_bounds() -> Result<()> {
    JoinTokenSpec {
        role: PeerRole::Agent,
        node_hint: Some("agent-1".into()),
        ttl_secs: 3600,
        max_uses: 1,
    }
    .validate()?;

    assert!(
        JoinTokenSpec {
            role: PeerRole::Agent,
            node_hint: None,
            ttl_secs: 0,
            max_uses: 1,
        }
        .validate()
        .is_err()
    );

    assert!(
        DiscoverRequest {
            since_revision: 0,
            wait_timeout_ms: MAX_DISCOVER_WAIT_MS + 1,
        }
        .validate()
        .is_err()
    );

    let mut pubkey = vec![0x04; P256_UNCOMPRESSED_PUBKEY_LEN];
    EnrollRequest {
        token_id: [1; 16],
        secret: [2; 16],
        node_id: "gw-s3-1".into(),
        dns_names: vec!["gw-s3-1.local".into()],
        ip_addrs: vec!["127.0.0.1".into()],
        pubkey_sec1: pubkey.clone(),
        pop_signature: vec![0x30; 70],
    }
    .validate()?;

    pubkey[0] = 0x02;
    assert!(
        EnrollRequest {
            token_id: [1; 16],
            secret: [2; 16],
            node_id: "gw-s3-1".into(),
            dns_names: vec![],
            ip_addrs: vec![],
            pubkey_sec1: pubkey,
            pop_signature: vec![0x30; 70],
        }
        .validate()
        .is_err()
    );

    let group_id = ReplicaGroupId([0xaa; 16]);
    let target_replica = ReplicaId([0xbb; 16]);
    assert!(
        ForceRecoverRequest {
            group_id,
            target_replica,
            confirm_subquorum_recovery: false,
            actor: "ops".into(),
            reason: "break glass".into(),
        }
        .validate()
        .is_err()
    );
    ForceRecoverRequest {
        group_id,
        target_replica,
        confirm_subquorum_recovery: true,
        actor: "ops".into(),
        reason: "break glass".into(),
    }
    .validate()?;

    let rec = ReplicaGroupRecord {
        group_id,
        leader_replica: target_replica,
        term: AuthorityTerm(2),
        members: vec![target_replica],
        erasure: None,
        last_promotion_ms: 1000,
        sub_quorum_fail_closed: false,
    };
    assert!(!rec.sub_quorum_fail_closed);
    rec.validate()?;
    Ok(())
}
