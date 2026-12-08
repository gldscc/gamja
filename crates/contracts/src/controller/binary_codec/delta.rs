//! Binary codecs for [`WatchTopologyDeltaRequest`], [`WatchTopologyDeltaReply`],
//! [`AggregatedLivenessReport`], [`LivenessDeltaReply`], and [`TopologyDelta`].

use super::{
    CTRL_WIRE_VERSION, WIRE_ENDIAN, check_decode_frame_size, check_encoded_frame_size,
    map_validation_as_corruption, read_replica_group_id, read_replica_id,
    topology_records::{
        read_agent_record, read_cluster_map_epoch, read_replica_group_record, write_agent_record,
        write_cluster_map_epoch, write_replica_group_record,
    },
    write_replica_group_id, write_replica_id,
};
use crate::{
    controller::{
        AggregatedLivenessReport, LivenessDeltaReply, MAX_CTRL_AGENTS_PER_FRAME,
        MAX_CTRL_GROUPS_PER_FRAME, MAX_CTRL_UNAVAILABLE_PER_FRAME, MAX_LIVENESS_NODES,
        MAX_NODE_ID_BYTES, TopologyDelta, WatchTopologyDeltaReply, WatchTopologyDeltaRequest,
        delta_wire::MAX_ADDR_BYTES,
    },
    replication::ReplicaId,
};
use model::{
    ChunkId, Error, Result,
    binary::{BinaryReader, BinaryWriter, Magic, open_sealed_frame, seal_versioned_frame},
    crypto::ct_eq,
};

const TOPOLOGY_DELTA_HASH_DOMAIN: &[u8] = b"gamja-topology-delta-v1:";
const ZERO_REPLICA_ID: ReplicaId = ReplicaId([0u8; 16]);

const WATCH_REPLY_FLAG_HAS_DELTA: u8 = 1 << 0;
const WATCH_REPLY_FLAG_HAS_SNAPSHOT: u8 = 1 << 1;
const WATCH_REPLY_FLAG_HAS_LEADER_ID: u8 = 1 << 2;
const WATCH_REPLY_FLAG_HAS_LEADER_ADDR: u8 = 1 << 3;
const WATCH_REPLY_FLAGS_VALID: u8 = WATCH_REPLY_FLAG_HAS_DELTA
    | WATCH_REPLY_FLAG_HAS_SNAPSHOT
    | WATCH_REPLY_FLAG_HAS_LEADER_ID
    | WATCH_REPLY_FLAG_HAS_LEADER_ADDR;

fn write_topology_delta_payload(writer: &mut BinaryWriter, delta: &TopologyDelta) -> Result<()> {
    writer.write_u64(delta.from_revision, WIRE_ENDIAN);
    writer.write_u64(delta.to_revision, WIRE_ENDIAN);
    writer.write_u64(delta.epoch, WIRE_ENDIAN);
    writer.write_bool(delta.requires_full_resync);
    writer.write_len_u32(
        delta.upserted_agents.len(),
        MAX_CTRL_AGENTS_PER_FRAME,
        "upserted_agents",
        WIRE_ENDIAN,
    )?;
    for agent in &delta.upserted_agents {
        write_agent_record(writer, agent)?;
    }
    writer.write_len_u32(
        delta.removed_agents.len(),
        MAX_CTRL_AGENTS_PER_FRAME,
        "removed_agents",
        WIRE_ENDIAN,
    )?;
    for replica in &delta.removed_agents {
        write_replica_id(writer, *replica);
    }
    writer.write_len_u32(
        delta.upserted_groups.len(),
        MAX_CTRL_GROUPS_PER_FRAME,
        "upserted_groups",
        WIRE_ENDIAN,
    )?;
    for group in &delta.upserted_groups {
        write_replica_group_record(writer, group)?;
    }
    writer.write_len_u32(
        delta.removed_groups.len(),
        MAX_CTRL_GROUPS_PER_FRAME,
        "removed_groups",
        WIRE_ENDIAN,
    )?;
    for group_id in &delta.removed_groups {
        write_replica_group_id(writer, *group_id);
    }
    writer.write_len_u32(
        delta.unavailable_replicas.len(),
        MAX_CTRL_UNAVAILABLE_PER_FRAME,
        "unavailable_replicas",
        WIRE_ENDIAN,
    )?;
    for replica in &delta.unavailable_replicas {
        write_replica_id(writer, *replica);
    }
    Ok(())
}

/// Compute the deterministic BLAKE3 digest over a [`TopologyDelta`]'s canonical binary payload.
pub fn compute_topology_delta_hash(delta: &TopologyDelta) -> Result<[u8; 32]> {
    let mut writer = BinaryWriter::with_capacity(128);
    writer.write_bytes(TOPOLOGY_DELTA_HASH_DOMAIN);
    write_topology_delta_payload(&mut writer, delta)?;
    Ok(ChunkId::from_bytes(writer.as_bytes()).0)
}

fn write_topology_delta(writer: &mut BinaryWriter, delta: &TopologyDelta) -> Result<()> {
    delta.validate()?;
    if delta.delta_hash != [0u8; 32] {
        let expected = compute_topology_delta_hash(delta)?;
        if !ct_eq(&delta.delta_hash, &expected) {
            return Err(Error::InvalidArgument(
                "topology delta_hash does not match canonical payload".into(),
            ));
        }
    }
    writer.write_bytes(&delta.delta_hash);
    write_topology_delta_payload(writer, delta)
}

fn read_topology_delta(reader: &mut BinaryReader<'_>) -> Result<TopologyDelta> {
    let delta_hash = reader.read_bytes::<32>()?;
    let from_revision = reader.read_u64(WIRE_ENDIAN)?;
    let to_revision = reader.read_u64(WIRE_ENDIAN)?;
    let epoch = reader.read_u64(WIRE_ENDIAN)?;
    let requires_full_resync = reader.read_bool()?;
    let upserted_agent_count =
        reader.read_len_u32(MAX_CTRL_AGENTS_PER_FRAME, "upserted_agents", WIRE_ENDIAN)?;
    let mut upserted_agents = Vec::with_capacity(upserted_agent_count.min(256));
    for _ in 0..upserted_agent_count {
        upserted_agents.push(read_agent_record(reader)?);
    }
    let removed_agent_count =
        reader.read_len_u32(MAX_CTRL_AGENTS_PER_FRAME, "removed_agents", WIRE_ENDIAN)?;
    let mut removed_agents = Vec::with_capacity(removed_agent_count.min(256));
    for _ in 0..removed_agent_count {
        removed_agents.push(read_replica_id(reader)?);
    }
    let upserted_group_count =
        reader.read_len_u32(MAX_CTRL_GROUPS_PER_FRAME, "upserted_groups", WIRE_ENDIAN)?;
    let mut upserted_groups = Vec::with_capacity(upserted_group_count.min(256));
    for _ in 0..upserted_group_count {
        upserted_groups.push(read_replica_group_record(reader)?);
    }
    let removed_group_count =
        reader.read_len_u32(MAX_CTRL_GROUPS_PER_FRAME, "removed_groups", WIRE_ENDIAN)?;
    let mut removed_groups = Vec::with_capacity(removed_group_count.min(256));
    for _ in 0..removed_group_count {
        removed_groups.push(read_replica_group_id(reader)?);
    }
    let unavail_count = reader.read_len_u32(
        MAX_CTRL_UNAVAILABLE_PER_FRAME,
        "unavailable_replicas",
        WIRE_ENDIAN,
    )?;
    let mut unavailable_replicas = Vec::with_capacity(unavail_count.min(256));
    for _ in 0..unavail_count {
        unavailable_replicas.push(read_replica_id(reader)?);
    }
    let delta = TopologyDelta {
        from_revision,
        to_revision,
        epoch,
        upserted_agents,
        removed_agents,
        upserted_groups,
        removed_groups,
        unavailable_replicas,
        requires_full_resync,
        delta_hash,
    };
    delta
        .validate()
        .map_err(|err| map_validation_as_corruption(err, "TopologyDelta"))?;
    if delta.delta_hash != [0u8; 32] {
        delta.verify_delta_hash()?;
    }
    Ok(delta)
}

/// Encode a [`WatchTopologyDeltaRequest`] into a BLAKE3-sealed [`Magic::CtrlWatchDeltaReq`] frame.
pub fn encode_watch_topology_delta_request(req: &WatchTopologyDeltaRequest) -> Result<Vec<u8>> {
    req.validate()?;
    seal_versioned_frame(
        Magic::CtrlWatchDeltaReq.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        24,
        |writer| {
            writer.write_u64(req.since_revision, WIRE_ENDIAN);
            writer.write_u64(req.wait_timeout_ms, WIRE_ENDIAN);
            match req.max_delta_entries {
                None => writer.write_u8(0),
                Some(cap) => {
                    writer.write_u8(1);
                    writer.write_len_u32(
                        cap,
                        MAX_CTRL_AGENTS_PER_FRAME,
                        "max_delta_entries",
                        WIRE_ENDIAN,
                    )?;
                }
            }
            Ok(())
        },
    )
}

/// Decode a BLAKE3-sealed [`Magic::CtrlWatchDeltaReq`] frame, failing closed on corruption.
pub fn decode_watch_topology_delta_request(bytes: &[u8]) -> Result<WatchTopologyDeltaRequest> {
    check_decode_frame_size(bytes, "WatchTopologyDeltaRequest")?;
    let mut reader = open_sealed_frame(
        bytes,
        Magic::CtrlWatchDeltaReq.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        "WatchTopologyDeltaRequest",
    )?;
    let since_revision = reader.read_u64(WIRE_ENDIAN)?;
    let wait_timeout_ms = reader.read_u64(WIRE_ENDIAN)?;
    let max_delta_entries = match reader.read_u8()? {
        0 => None,
        1 => Some(reader.read_len_u32(
            MAX_CTRL_AGENTS_PER_FRAME,
            "max_delta_entries",
            WIRE_ENDIAN,
        )?),
        other => {
            return Err(Error::Corruption(
                format!("corrupt WatchTopologyDeltaRequest: invalid max_delta_entries tag {other}")
                    .into(),
            ));
        }
    };
    reader.finish()?;
    let req = WatchTopologyDeltaRequest {
        since_revision,
        wait_timeout_ms,
        max_delta_entries,
    };
    req.validate()
        .map_err(|err| map_validation_as_corruption(err, "WatchTopologyDeltaRequest"))?;
    Ok(req)
}

/// Encode a [`WatchTopologyDeltaReply`] into a BLAKE3-sealed [`Magic::CtrlWatchDeltaRep`] frame.
pub fn encode_watch_topology_delta_reply(reply: &WatchTopologyDeltaReply) -> Result<Vec<u8>> {
    if reply.leader_addr.len() > MAX_ADDR_BYTES {
        return Err(Error::InvalidArgument(
            "watch topology delta reply leader_addr exceeds MAX_ADDR_BYTES".into(),
        ));
    }
    let mut flags = 0u8;
    if reply.delta.is_some() {
        flags |= WATCH_REPLY_FLAG_HAS_DELTA;
    }
    if reply.full_snapshot.is_some() {
        flags |= WATCH_REPLY_FLAG_HAS_SNAPSHOT;
    }
    if reply.leader_id != ZERO_REPLICA_ID {
        flags |= WATCH_REPLY_FLAG_HAS_LEADER_ID;
    }
    if !reply.leader_addr.is_empty() {
        flags |= WATCH_REPLY_FLAG_HAS_LEADER_ADDR;
    }
    let frame = seal_versioned_frame(
        Magic::CtrlWatchDeltaRep.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        48,
        |writer| {
            writer.write_u8(flags);
            writer.write_u64(reply.revision, WIRE_ENDIAN);
            writer.write_u64(reply.epoch, WIRE_ENDIAN);
            if flags & WATCH_REPLY_FLAG_HAS_LEADER_ID != 0 {
                write_replica_id(writer, reply.leader_id);
            }
            if flags & WATCH_REPLY_FLAG_HAS_LEADER_ADDR != 0 {
                writer.write_str_u16(
                    &reply.leader_addr,
                    MAX_ADDR_BYTES,
                    "leader_addr",
                    WIRE_ENDIAN,
                )?;
            }
            if let Some(delta) = &reply.delta {
                write_topology_delta(writer, delta)?;
            }
            if let Some(snapshot) = &reply.full_snapshot {
                write_cluster_map_epoch(writer, snapshot)?;
            }
            Ok(())
        },
    )?;
    check_encoded_frame_size(&frame, "WatchTopologyDeltaReply")?;
    Ok(frame)
}

/// Decode a BLAKE3-sealed [`Magic::CtrlWatchDeltaRep`] frame, failing closed on corruption.
pub fn decode_watch_topology_delta_reply(bytes: &[u8]) -> Result<WatchTopologyDeltaReply> {
    check_decode_frame_size(bytes, "WatchTopologyDeltaReply")?;
    let mut reader = open_sealed_frame(
        bytes,
        Magic::CtrlWatchDeltaRep.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        "WatchTopologyDeltaReply",
    )?;
    let flags = reader.read_u8()?;
    if flags & !WATCH_REPLY_FLAGS_VALID != 0 {
        return Err(Error::Corruption(
            format!("corrupt WatchTopologyDeltaReply: unknown flags 0x{flags:02x}").into(),
        ));
    }
    let revision = reader.read_u64(WIRE_ENDIAN)?;
    let epoch = reader.read_u64(WIRE_ENDIAN)?;
    let leader_id = if flags & WATCH_REPLY_FLAG_HAS_LEADER_ID != 0 {
        let id = read_replica_id(&mut reader)?;
        if id == ZERO_REPLICA_ID {
            return Err(Error::Corruption(
                "corrupt WatchTopologyDeltaReply: zero leader_id with HAS_LEADER_ID flag".into(),
            ));
        }
        id
    } else {
        ZERO_REPLICA_ID
    };
    let leader_addr = if flags & WATCH_REPLY_FLAG_HAS_LEADER_ADDR != 0 {
        let addr = reader
            .read_str_u16(MAX_ADDR_BYTES, "leader_addr", WIRE_ENDIAN)?
            .to_owned();
        if addr.is_empty() {
            return Err(Error::Corruption(
                "corrupt WatchTopologyDeltaReply: empty leader_addr with HAS_LEADER_ADDR flag"
                    .into(),
            ));
        }
        addr
    } else {
        String::new()
    };
    let delta = if flags & WATCH_REPLY_FLAG_HAS_DELTA != 0 {
        Some(read_topology_delta(&mut reader)?)
    } else {
        None
    };
    let full_snapshot = if flags & WATCH_REPLY_FLAG_HAS_SNAPSHOT != 0 {
        Some(read_cluster_map_epoch(&mut reader)?)
    } else {
        None
    };
    reader.finish()?;
    Ok(WatchTopologyDeltaReply {
        revision,
        epoch,
        leader_id,
        leader_addr,
        delta,
        full_snapshot,
    })
}

fn write_node_id_list(
    writer: &mut BinaryWriter,
    nodes: &[String],
    field: &'static str,
) -> Result<()> {
    writer.write_len_u32(nodes.len(), MAX_LIVENESS_NODES, field, WIRE_ENDIAN)?;
    for node in nodes {
        writer.write_str_u16(node, MAX_NODE_ID_BYTES, field, WIRE_ENDIAN)?;
    }
    Ok(())
}

fn read_node_id_list(reader: &mut BinaryReader<'_>, field: &'static str) -> Result<Vec<String>> {
    let count = reader.read_len_u32(MAX_LIVENESS_NODES, field, WIRE_ENDIAN)?;
    let mut out = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        out.push(
            reader
                .read_str_u16(MAX_NODE_ID_BYTES, field, WIRE_ENDIAN)?
                .to_owned(),
        );
    }
    Ok(out)
}

/// Encode an [`AggregatedLivenessReport`] into a BLAKE3-sealed [`Magic::CtrlLivenessDeltaReq`] frame.
pub fn encode_liveness_delta_request(report: &AggregatedLivenessReport) -> Result<Vec<u8>> {
    report.validate()?;
    let total = report.dead_nodes.len() + report.alive_nodes.len() + report.degraded_nodes.len();
    let frame = seal_versioned_frame(
        Magic::CtrlLivenessDeltaReq.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        32usize.saturating_add(total.saturating_mul(16)),
        |writer| {
            writer.write_u64(report.reported_at_ms, WIRE_ENDIAN);
            write_node_id_list(writer, &report.dead_nodes, "dead_nodes")?;
            write_node_id_list(writer, &report.alive_nodes, "alive_nodes")?;
            write_node_id_list(writer, &report.degraded_nodes, "degraded_nodes")?;
            Ok(())
        },
    )?;
    check_encoded_frame_size(&frame, "AggregatedLivenessReport")?;
    Ok(frame)
}

/// Decode a BLAKE3-sealed [`Magic::CtrlLivenessDeltaReq`] frame, failing closed on corruption.
pub fn decode_liveness_delta_request(bytes: &[u8]) -> Result<AggregatedLivenessReport> {
    check_decode_frame_size(bytes, "AggregatedLivenessReport")?;
    let mut reader = open_sealed_frame(
        bytes,
        Magic::CtrlLivenessDeltaReq.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        "AggregatedLivenessReport",
    )?;
    let reported_at_ms = reader.read_u64(WIRE_ENDIAN)?;
    let dead_nodes = read_node_id_list(&mut reader, "dead_nodes")?;
    let alive_nodes = read_node_id_list(&mut reader, "alive_nodes")?;
    let degraded_nodes = read_node_id_list(&mut reader, "degraded_nodes")?;
    reader.finish()?;
    let report = AggregatedLivenessReport {
        reported_at_ms,
        dead_nodes,
        alive_nodes,
        degraded_nodes,
    };
    report
        .validate()
        .map_err(|err| map_validation_as_corruption(err, "AggregatedLivenessReport"))?;
    Ok(report)
}

/// Encode a [`LivenessDeltaReply`] into a BLAKE3-sealed [`Magic::CtrlLivenessDeltaRep`] frame.
pub fn encode_liveness_delta_reply(reply: &LivenessDeltaReply) -> Result<Vec<u8>> {
    seal_versioned_frame(
        Magic::CtrlLivenessDeltaRep.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        24,
        |writer| {
            writer.write_u64(reply.revision, WIRE_ENDIAN);
            writer.write_u64(reply.epoch, WIRE_ENDIAN);
            writer.write_len_u32(
                reply.accepted_alive,
                MAX_LIVENESS_NODES,
                "accepted_alive",
                WIRE_ENDIAN,
            )?;
            writer.write_len_u32(
                reply.transitions_committed,
                MAX_LIVENESS_NODES,
                "transitions_committed",
                WIRE_ENDIAN,
            )?;
            Ok(())
        },
    )
}

/// Decode a BLAKE3-sealed [`Magic::CtrlLivenessDeltaRep`] frame, failing closed on corruption.
pub fn decode_liveness_delta_reply(bytes: &[u8]) -> Result<LivenessDeltaReply> {
    check_decode_frame_size(bytes, "LivenessDeltaReply")?;
    let mut reader = open_sealed_frame(
        bytes,
        Magic::CtrlLivenessDeltaRep.as_bytes(),
        CTRL_WIRE_VERSION,
        WIRE_ENDIAN,
        "LivenessDeltaReply",
    )?;
    let revision = reader.read_u64(WIRE_ENDIAN)?;
    let epoch = reader.read_u64(WIRE_ENDIAN)?;
    let accepted_alive = reader.read_len_u32(MAX_LIVENESS_NODES, "accepted_alive", WIRE_ENDIAN)?;
    let transitions_committed =
        reader.read_len_u32(MAX_LIVENESS_NODES, "transitions_committed", WIRE_ENDIAN)?;
    reader.finish()?;
    Ok(LivenessDeltaReply {
        revision,
        epoch,
        accepted_alive,
        transitions_committed,
    })
}
