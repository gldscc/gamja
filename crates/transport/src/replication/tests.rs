use super::*;
use crate::ClientConfig;
use bytes::Bytes;
use contracts::replication::{
    AuthorityTerm, FetchLogReply, FetchLogRequest, QuorumReplica, ReadFenceReply, ReadFenceRequest,
    ReplicaGroupId, ReplicaId, ReplicateReply, ReplicatedBatch, ReplicatedEntry, SegmentId,
    ShardDigest, ShardKey, ShardMeta, ShardStore,
};
use model::{ChunkId, Error, Result};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

const TOKEN: &str = "replication-transport-test-bearer-token-32b";

fn replica(n: u8) -> ReplicaId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaId(b)
}

fn group(n: u8) -> ReplicaGroupId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaGroupId(b)
}

fn segment(n: u8) -> SegmentId {
    let mut b = [0u8; 16];
    b[15] = n;
    SegmentId(b)
}

fn make_entry(order: u64, payload: Vec<u8>) -> ReplicatedEntry {
    let payload_hash = ChunkId::from_bytes(&payload);
    ReplicatedEntry {
        order,
        epoch: 7,
        origin_incarnation: [0x11; 16],
        origin_sequence: order,
        mutation: format!("BLK1-entry-{order}").into_bytes(),
        payload: Bytes::from(payload),
        payload_hash,
    }
}

fn make_batch(
    term: u64,
    prev_order: u64,
    prev_term: u64,
    entries: Vec<ReplicatedEntry>,
) -> ReplicatedBatch {
    ReplicatedBatch {
        group: group(1),
        term: AuthorityTerm(term),
        leader: replica(1),
        prev_order,
        prev_term: AuthorityTerm(prev_term),
        leader_commit: prev_order,
        entries,
    }
}

struct MockQuorum {
    id: ReplicaId,
    term: Mutex<AuthorityTerm>,
    log: Mutex<Vec<ReplicatedBatch>>,
}

impl MockQuorum {
    fn new(id: ReplicaId, term: u64) -> Self {
        Self {
            id,
            term: Mutex::new(AuthorityTerm(term)),
            log: Mutex::new(Vec::new()),
        }
    }

    fn set_term(&self, term: u64) {
        *self.term.lock().unwrap() = AuthorityTerm(term);
    }
}

impl QuorumReplica for MockQuorum {
    fn replica_id(&self) -> ReplicaId {
        self.id
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        batch.validate()?;
        let mut current = self.term.lock().unwrap();
        if batch.term < *current {
            return Ok(ReplicateReply::StaleTerm {
                current_term: *current,
            });
        }
        if batch.term > *current {
            *current = batch.term;
        }
        let mut log = self.log.lock().unwrap();
        let last_order = log.last().map_or(0, ReplicatedBatch::last_order);
        let last_term = log.last().map_or(AuthorityTerm::ZERO, |b| b.term);
        if batch.prev_order > last_order {
            return Ok(ReplicateReply::LogGap {
                term: *current,
                last_durable_order: last_order,
                last_durable_term: last_term,
            });
        }
        let durable_order = batch.last_order();
        log.push(batch.clone());
        Ok(ReplicateReply::Accepted {
            term: *current,
            durable_order,
        })
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        request.validate()?;
        let current = *self.term.lock().unwrap();
        if request.term < current {
            return Ok(ReadFenceReply::StaleTerm {
                current_term: current,
            });
        }
        let durable_order = self
            .log
            .lock()
            .unwrap()
            .last()
            .map_or(0, ReplicatedBatch::last_order);
        Ok(ReadFenceReply::Confirmed {
            term: current,
            durable_order,
        })
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        request.validate()?;
        let current = *self.term.lock().unwrap();
        let log = self.log.lock().unwrap();
        let mut batches = Vec::new();
        let mut bytes = 0usize;
        let mut has_more = false;
        for batch in log.iter().filter(|b| b.last_order() > request.after_order) {
            if batches.len() >= request.max_entries as usize
                || bytes + batch.total_payload_bytes() > request.max_bytes as usize
            {
                has_more = true;
                break;
            }
            bytes += batch.total_payload_bytes();
            batches.push(batch.clone());
        }
        let leader_commit = log.last().map_or(0, ReplicatedBatch::last_order);
        Ok(FetchLogReply {
            term: current,
            leader_commit,
            earliest_retained_order: log.first().map_or(0, ReplicatedBatch::first_order),
            batches,
            has_more,
        })
    }
}

struct MockShardStore {
    id: ReplicaId,
    shards: Mutex<BTreeMap<ShardKey, (ShardMeta, Vec<u8>)>>,
    corrupt_on_get: AtomicBool,
}

impl MockShardStore {
    fn new(id: ReplicaId) -> Self {
        Self {
            id,
            shards: Mutex::new(BTreeMap::new()),
            corrupt_on_get: AtomicBool::new(false),
        }
    }

    fn corrupt_stored_byte(&self, key: ShardKey) {
        let mut map = self.shards.lock().unwrap();
        if let Some((_, data)) = map.get_mut(&key) {
            data[0] ^= 0xff;
        }
    }
}

impl ShardStore for MockShardStore {
    fn replica_id(&self) -> ReplicaId {
        self.id
    }

    fn put_shard(&self, meta: ShardMeta, input: &mut dyn Read) -> Result<()> {
        meta.validate()?;
        let mut data = Vec::new();
        input.read_to_end(&mut data)?;
        if data.len() as u64 != meta.len {
            return Err(Error::InvalidArgument("shard length mismatch"));
        }
        if ShardDigest::from_bytes(&data) != meta.digest {
            return Err(Error::Corruption("shard digest mismatch on store".into()));
        }
        self.shards.lock().unwrap().insert(meta.key, (meta, data));
        Ok(())
    }

    fn get_shard(&self, key: ShardKey, output: &mut dyn Write) -> Result<ShardMeta> {
        let map = self.shards.lock().unwrap();
        let (meta, data) = map.get(&key).ok_or(Error::NotFound)?;
        if self.corrupt_on_get.load(Ordering::Relaxed) {
            let mut bad = data.clone();
            bad[0] ^= 0x5a;
            output.write_all(&bad)?;
        } else {
            output.write_all(data)?;
        }
        Ok(*meta)
    }

    fn get_shard_range(
        &self,
        key: ShardKey,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<ShardMeta> {
        let map = self.shards.lock().unwrap();
        let (meta, data) = map.get(&key).ok_or(Error::NotFound)?;
        let end = offset
            .checked_add(length)
            .filter(|&e| e <= meta.len)
            .ok_or(Error::InvalidArgument("range out of bounds"))?;
        output.write_all(&data[offset as usize..end as usize])?;
        Ok(*meta)
    }

    fn head_shard(&self, key: ShardKey, verify_checksum: bool) -> Result<ShardMeta> {
        let map = self.shards.lock().unwrap();
        let (meta, data) = map.get(&key).ok_or(Error::NotFound)?;
        if verify_checksum && ShardDigest::from_bytes(data) != meta.digest {
            return Err(Error::Corruption("on-disk shard bit-rot detected".into()));
        }
        Ok(*meta)
    }

    fn delete_shard(&self, key: ShardKey) -> Result<()> {
        self.shards.lock().unwrap().remove(&key);
        Ok(())
    }
}

fn run_all_eight_rpcs(
    client: &ReplicationClient,
    quorum: &MockQuorum,
    shards: &MockShardStore,
) -> Result<()> {
    // 1. ReplicateBatch: multi-MiB batch (> 1 MiB MAX_MESSAGE) across 3 entries!
    let big_a = vec![0xau8; 900 * 1024];
    let big_b = vec![0xbu8; 900 * 1024];
    let big_c = vec![0xcu8; 700 * 1024];
    let batch1 = make_batch(
        2,
        0,
        0,
        vec![
            make_entry(1, big_a),
            make_entry(2, big_b),
            make_entry(3, big_c),
        ],
    );
    assert_eq!(
        client.replicate_batch(&batch1)?,
        ReplicateReply::Accepted {
            term: AuthorityTerm(2),
            durable_order: 3,
        }
    );

    // LogGap detection when prev_order > durable_order.
    let gap_batch = make_batch(2, 10, 2, vec![make_entry(11, b"gap".to_vec())]);
    assert_eq!(
        client.replicate_batch(&gap_batch)?,
        ReplicateReply::LogGap {
            term: AuthorityTerm(2),
            last_durable_order: 3,
            last_durable_term: AuthorityTerm(2),
        }
    );

    // 2. ReadFence: Confirmed in current term, StaleTerm when follower advances term.
    let fence_req = ReadFenceRequest {
        group: group(1),
        term: AuthorityTerm(2),
        leader: replica(1),
        read_order: 3,
    };
    assert_eq!(
        client.read_fence(fence_req)?,
        ReadFenceReply::Confirmed {
            term: AuthorityTerm(2),
            durable_order: 3,
        }
    );
    quorum.set_term(5);
    assert_eq!(
        client.read_fence(fence_req)?,
        ReadFenceReply::StaleTerm {
            current_term: AuthorityTerm(5),
        }
    );
    assert_eq!(
        client.replicate_batch(&batch1)?,
        ReplicateReply::StaleTerm {
            current_term: AuthorityTerm(5),
        }
    );

    // 3. FetchLog: streams multi-MiB batch (> 1 MiB MAX_MESSAGE) cleanly!
    let fetched = client.fetch_log(FetchLogRequest {
        group: group(1),
        requester: replica(2),
        min_term: AuthorityTerm(2),
        after_order: 0,
        max_entries: 16,
        max_bytes: 4 * 1024 * 1024,
    })?;
    assert_eq!(fetched.term, AuthorityTerm(5));
    assert_eq!(fetched.leader_commit, 3);
    assert_eq!(fetched.batches, vec![batch1]);
    assert!(!fetched.has_more);

    // 4. PutShard: 512 KiB streamed across 8 x 64 KiB frames.
    let shard_data: Vec<u8> = (0..(512 * 1024)).map(|i| (i % 251) as u8).collect();
    let key = ShardKey {
        segment: segment(9),
        shard_index: 2,
    };
    let meta = ShardMeta {
        key,
        len: shard_data.len() as u64,
        digest: ShardDigest::from_bytes(&shard_data),
        manifest_epoch: 1,
    };
    client.put_shard(meta, &mut shard_data.as_slice())?;

    // 5. HeadShard (fast & deep scrub).
    assert_eq!(client.head_shard(key, false)?, meta);
    assert_eq!(client.head_shard(key, true)?, meta);

    // 6. GetShard: full BLAKE3-verified streaming read.
    let mut got = Vec::new();
    assert_eq!(client.get_shard(key, &mut got)?, meta);
    assert_eq!(got, shard_data);

    // 7. GetShardRange: unaligned subrange across frame boundaries.
    let mut sub = Vec::new();
    let offset = 65_000u64;
    let length = 140_000u64;
    assert_eq!(client.get_shard_range(key, offset, length, &mut sub)?, meta);
    assert_eq!(sub, shard_data[offset as usize..(offset + length) as usize]);

    // 8. DeleteShard: removes shard and is idempotent.
    client.delete_shard(key)?;
    client.delete_shard(key)?;
    assert!(matches!(
        client.head_shard(key, false),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        client.get_shard(key, &mut Vec::new()),
        Err(Error::NotFound)
    ));
    let _ = shards;
    Ok(())
}

#[test]
fn loopback_roundtrips_all_eight_rpcs_including_multi_mib_streaming() -> Result<()> {
    let quorum = Arc::new(MockQuorum::new(replica(2), 1));
    let shards = Arc::new(MockShardStore::new(replica(2)));
    let server = start_replication(
        ServerConfig::loopback(0, TOKEN),
        Some(quorum.clone()),
        Some(shards.clone()),
    )?;
    let client =
        ReplicationClient::with_config(replica(2), ClientConfig::new(server.address(), TOKEN))?;
    run_all_eight_rpcs(&client, &quorum, &shards)?;
    server.shutdown()
}

#[test]
fn mtls_roundtrips_all_eight_rpcs_and_rejects_unauthorized_peers() -> Result<()> {
    let dir = tempfile::tempdir()?;
    generate_mtls_certs(dir.path())?;
    let ca = fs::read(dir.path().join("ca.crt"))?;
    let server_crt = fs::read(dir.path().join("server.crt"))?;
    let server_key = fs::read(dir.path().join("server.key"))?;
    let client_crt = fs::read(dir.path().join("client.crt"))?;
    let client_key = fs::read(dir.path().join("client.key"))?;

    let quorum = Arc::new(MockQuorum::new(replica(3), 1));
    let shards = Arc::new(MockShardStore::new(replica(3)));
    let mut srv_cfg = ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)));
    srv_cfg.auth_mode = crate::AuthMode::MtlsAndBearer;
    srv_cfg.token = TOKEN.into();
    let server = start_replication_tls(
        srv_cfg,
        Some(quorum.clone()),
        Some(shards.clone()),
        &server_crt,
        &server_key,
        &ca,
    )?;

    let client = ReplicationClient::with_tls(
        replica(3),
        ClientConfig::new(server.address(), TOKEN),
        &ca,
        &client_crt,
        &client_key,
    )?;
    run_all_eight_rpcs(&client, &quorum, &shards)?;

    // Wrong bearer token rejected with Unauthorized even with valid mTLS cert.
    let bad_token = ReplicationClient::with_tls(
        replica(3),
        ClientConfig::new(server.address(), "wrong-token-of-sufficient-length-32b"),
        &ca,
        &client_crt,
        &client_key,
    )?;
    assert!(matches!(
        bad_token.head_shard(
            ShardKey {
                segment: segment(1),
                shard_index: 0,
            },
            false
        ),
        Err(Error::Unauthorized)
    ));

    server.shutdown()
}

#[test]
fn blake3_corruption_is_rejected_fail_closed_on_put_get_and_head() -> Result<()> {
    let shards = Arc::new(MockShardStore::new(replica(2)));
    let server = start_replication(ServerConfig::loopback(0, TOKEN), None, Some(shards.clone()))?;
    let client =
        ReplicationClient::with_config(replica(2), ClientConfig::new(server.address(), TOKEN))?;

    let key = ShardKey {
        segment: segment(4),
        shard_index: 0,
    };
    let good = vec![0x42u8; 128 * 1024];
    let bad_meta = ShardMeta {
        key,
        len: good.len() as u64,
        digest: ShardDigest::from_bytes(b"different-digest"),
        manifest_epoch: 1,
    };
    // PutShard with mismatched digest fails closed and does NOT persist.
    assert!(matches!(
        client.put_shard(bad_meta, &mut good.as_slice()),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        client.head_shard(key, false),
        Err(Error::NotFound)
    ));

    // Store valid shard, then simulate in-flight corruption during GetShard.
    let good_meta = ShardMeta {
        digest: ShardDigest::from_bytes(&good),
        ..bad_meta
    };
    client.put_shard(good_meta, &mut good.as_slice())?;
    shards.corrupt_on_get.store(true, Ordering::Relaxed);
    assert!(matches!(
        client.get_shard(key, &mut Vec::new()),
        Err(Error::Corruption(_))
    ));
    shards.corrupt_on_get.store(false, Ordering::Relaxed);

    // Simulate on-disk bit-rot detected by HeadShard(verify_checksum = true).
    shards.corrupt_stored_byte(key);
    assert_eq!(client.head_shard(key, false)?, good_meta);
    assert!(matches!(
        client.head_shard(key, true),
        Err(Error::Corruption(_))
    ));
    server.shutdown()
}

#[test]
fn server_enforces_memory_reserve_max_stream_bytes_and_non_loopback_tls() -> Result<()> {
    let quorum = Arc::new(MockQuorum::new(replica(2), 1));
    let shards = Arc::new(MockShardStore::new(replica(2)));

    // Non-loopback plaintext rejected on both server and client.
    let non_loopback = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 9443);
    let mut non_loopback_srv = ServerConfig::loopback(9443, TOKEN);
    non_loopback_srv.bind = non_loopback;
    assert!(matches!(
        start_replication(non_loopback_srv, Some(quorum.clone()), None),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        ReplicationClient::with_config(replica(2), ClientConfig::new(non_loopback, TOKEN)),
        Err(Error::InvalidArgument(_))
    ));

    // Verify O(64 KiB) server memory reservation for streaming PutShard & GetShard,
    // and strict MemoryReserve denial for oversized ReplicateBatch.
    let peak_single = Arc::new(AtomicUsize::new(0));
    let cap = Arc::new(AtomicUsize::new(512 * 1024));
    let denied_reservations = Arc::new(AtomicUsize::new(0));
    let peak_ref = peak_single.clone();
    let cap_ref = cap.clone();
    let denied_ref = denied_reservations.clone();
    let mut cfg = ServerConfig::loopback(0, TOKEN);
    cfg.max_stream_bytes = 2 * 1024 * 1024;
    cfg.memory_reserve = Some(Arc::new(move |bytes| {
        peak_ref.fetch_max(bytes, Ordering::SeqCst);
        if bytes > cap_ref.load(Ordering::SeqCst) {
            denied_ref.fetch_add(1, Ordering::SeqCst);
            return Err(Error::ResourceExhausted(
                "replication memory reserve cap exceeded".into(),
            ));
        }
        Ok(Box::new(()))
    }));
    let server = start_replication(cfg, Some(quorum.clone()), Some(shards.clone()))?;
    let client =
        ReplicationClient::with_config(replica(2), ClientConfig::new(server.address(), TOKEN))?;

    // A 1.5 MiB shard uploads & downloads cleanly under a 512 KiB MemoryReserve cap!
    let big_shard = vec![0x77u8; 1536 * 1024];
    let key = ShardKey {
        segment: segment(7),
        shard_index: 0,
    };
    let meta = ShardMeta {
        key,
        len: big_shard.len() as u64,
        digest: ShardDigest::from_bytes(&big_shard),
        manifest_epoch: 1,
    };
    client.put_shard(meta, &mut big_shard.as_slice())?;
    let mut out = Vec::with_capacity(big_shard.len());
    client.get_shard(key, &mut out)?;
    assert_eq!(out, big_shard);
    assert!(peak_single.load(Ordering::SeqCst) <= 512 * 1024);
    assert_eq!(denied_reservations.load(Ordering::SeqCst), 0);

    // A 600 KiB ReplicateBatch exceeds the 512 KiB MemoryReserve cap -> rejected fail-closed
    // before reading the payload (early server close mid-upload may surface as
    // ResourceExhausted or OutcomeUnknown on the client).
    let batch_over_mem = make_batch(1, 0, 0, vec![make_entry(1, vec![0x33u8; 600 * 1024])]);
    assert!(matches!(
        client.replicate_batch(&batch_over_mem),
        Err(Error::ResourceExhausted(_)) | Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(denied_reservations.load(Ordering::SeqCst), 1);
    assert!(peak_single.load(Ordering::SeqCst) >= 600 * 1024);
    assert!(quorum.log.lock().unwrap().is_empty());

    // Client-side max_stream_bytes rejects both PutShard and GetShard deterministically.
    let mut small_cfg = ClientConfig::new(server.address(), TOKEN);
    small_cfg.max_stream_bytes = 1024;
    let small_client = ReplicationClient::with_config(replica(2), small_cfg)?;
    assert!(matches!(
        small_client.put_shard(meta, &mut big_shard.as_slice()),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        small_client.get_shard(key, &mut Vec::new()),
        Err(Error::ResourceExhausted(_))
    ));

    // A shard exceeding the server's max_stream_bytes (2 MiB) is rejected fail-closed
    // (early server close mid-upload may surface as ResourceExhausted or OutcomeUnknown)
    // and is never stored.
    let too_big = vec![0x88u8; 2 * 1024 * 1024 + 1024];
    let too_big_meta = ShardMeta {
        key: ShardKey {
            segment: segment(8),
            shard_index: 0,
        },
        len: too_big.len() as u64,
        digest: ShardDigest::from_bytes(&too_big),
        manifest_epoch: 1,
    };
    assert!(matches!(
        client.put_shard(too_big_meta, &mut too_big.as_slice()),
        Err(Error::ResourceExhausted(_)) | Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        shards.head_shard(too_big_meta.key, false),
        Err(Error::NotFound)
    ));
    server.shutdown()
}

#[test]
fn fetch_log_streaming_enforces_frame_and_wire_bounds() -> Result<()> {
    use super::wire as repl_wire;
    use crate::wire::{FRAME_BYTES, stream};

    let mut encoded_reply = Vec::new();
    let batch_a = make_batch(2, 0, 0, vec![make_entry(1, vec![0x11u8; 90 * 1024])]);
    let batch_b = make_batch(2, 1, 2, vec![make_entry(2, vec![0x22u8; 70 * 1024])]);
    let expected = FetchLogReply {
        term: AuthorityTerm(2),
        leader_commit: 2,
        earliest_retained_order: 1,
        batches: vec![batch_a, batch_b],
        has_more: true,
    };
    repl_wire::write_fetch_log_reply(&expected, &mut encoded_reply)?;

    let frame_stream = |payload: &[u8]| -> Vec<u8> {
        let mut out = stream::prefix().to_vec();
        for chunk in payload.chunks(FRAME_BYTES) {
            out.extend_from_slice(&stream::data(chunk));
        }
        out.extend_from_slice(&stream::terminal(Ok(())));
        out
    };

    // Multi-frame stream decodes directly in 1 pass and matches exact reply.
    let valid_wire = frame_stream(&encoded_reply);
    let decoded = repl_wire::read_fetch_log_reply_stream(
        std::io::Cursor::new(&valid_wire),
        repl_wire::MAX_FETCH_LOG_WIRE_BYTES,
    )?;
    assert_eq!(decoded, expected);

    // Total wire byte bound exceeded is rejected fail-closed.
    assert!(matches!(
        repl_wire::read_fetch_log_reply_stream(
            std::io::Cursor::new(&valid_wire),
            (encoded_reply.len() - 1) as u64,
        ),
        Err(Error::Corruption(_))
    ));

    // Oversized data frame (> FRAME_BYTES) is rejected fail-closed.
    let mut oversized_frame = stream::prefix().to_vec();
    oversized_frame.push(1);
    oversized_frame.extend_from_slice(&((FRAME_BYTES as u32) + 1).to_le_bytes());
    assert!(matches!(
        repl_wire::read_fetch_log_reply_stream(
            std::io::Cursor::new(&oversized_frame),
            repl_wire::MAX_FETCH_LOG_WIRE_BYTES,
        ),
        Err(Error::Corruption(_))
    ));

    // Zero-length data frame is rejected fail-closed.
    let mut zero_data_frame = stream::prefix().to_vec();
    zero_data_frame.extend_from_slice(&[1, 0, 0, 0, 0]);
    assert!(matches!(
        repl_wire::read_fetch_log_reply_stream(
            std::io::Cursor::new(&zero_data_frame),
            repl_wire::MAX_FETCH_LOG_WIRE_BYTES,
        ),
        Err(Error::Corruption(_))
    ));

    // Truncated stream mid-frame surfaces incomplete error, and premature terminal frame surfaces Corruption.
    let truncated = &valid_wire[..valid_wire.len() / 2];
    assert!(matches!(
        repl_wire::read_fetch_log_reply_stream(
            std::io::Cursor::new(truncated),
            repl_wire::MAX_FETCH_LOG_WIRE_BYTES,
        ),
        Err(Error::OutcomeUnknown(_))
    ));
    let mut premature_terminal = frame_stream(&encoded_reply[..encoded_reply.len() - 10]);
    assert!(matches!(
        repl_wire::read_fetch_log_reply_stream(
            std::io::Cursor::new(&premature_terminal),
            repl_wire::MAX_FETCH_LOG_WIRE_BYTES,
        ),
        Err(Error::Corruption(_))
    ));

    // Trailing raw bytes after terminal frame rejected, and terminal remote error propagated.
    let mut trailing = valid_wire.clone();
    trailing.push(0xaa);
    assert!(matches!(
        repl_wire::read_fetch_log_reply_stream(
            std::io::Cursor::new(&trailing),
            repl_wire::MAX_FETCH_LOG_WIRE_BYTES,
        ),
        Err(Error::Corruption(_))
    ));

    premature_terminal.clear();
    premature_terminal.extend_from_slice(&stream::prefix());
    premature_terminal.extend_from_slice(&stream::terminal(Err(Error::Conflict(
        "remote fetch error".into(),
    ))));
    assert!(matches!(
        repl_wire::read_fetch_log_reply_stream(
            std::io::Cursor::new(&premature_terminal),
            repl_wire::MAX_FETCH_LOG_WIRE_BYTES,
        ),
        Err(Error::Conflict(_))
    ));

    Ok(())
}

fn generate_mtls_certs(path: &Path) -> Result<()> {
    let openssl = |args: &[&str]| -> Result<()> {
        let output = Command::new("openssl")
            .current_dir(path)
            .args(args)
            .output()?;
        if !output.status.success() {
            return Err(Error::Conflict(format!(
                "openssl test fixture failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(())
    };
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.crt",
        "-days",
        "1",
        "-subj",
        "/CN=Gamja Replication Test CA",
    ])?;
    for (name, ext) in [
        (
            "server",
            "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,URI:spiffe://gamja.local/role/agent/id/agent-srv\n",
        ),
        (
            "client",
            "extendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://gamja.local/role/agent/id/agent-1\n",
        ),
    ] {
        fs::write(path.join("ext.cnf"), ext)?;
        openssl(&[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            &format!("{name}.key"),
            "-out",
            &format!("{name}.csr"),
            "-subj",
            &format!("/CN={name}"),
        ])?;
        openssl(&[
            "x509",
            "-req",
            "-in",
            &format!("{name}.csr"),
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            &format!("{name}.crt"),
            "-days",
            "1",
            "-extfile",
            "ext.cnf",
        ])?;
    }
    Ok(())
}
