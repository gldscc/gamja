//! Binary codecs for [`AggregatedLivenessReport`] and [`LivenessDeltaReply`].

use super::{
    CTRL_WIRE_VERSION, WIRE_ENDIAN, check_decode_frame_size, check_encoded_frame_size,
    map_validation_as_corruption,
};
use crate::controller::{
    AggregatedLivenessReport, LivenessDeltaReply, MAX_LIVENESS_NODES, MAX_NODE_ID_BYTES,
};
use model::{
    Result,
    binary::{BinaryReader, BinaryWriter, Magic, open_sealed_frame, seal_versioned_frame},
};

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
