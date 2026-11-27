//! Binary wire encoder and decoder for `TableRpcResponse`.

use super::{
    codec::{Reader, TableRpcResponse, Writer, corrupt},
    dto::{
        BatchGetResp, BatchGetTableItems, BatchWriteResp, CdcEventKind, CompactVectorsResp,
        MAX_BATCH_GET_ITEMS, MAX_CDC_POLL_LIMIT, MAX_VECTOR_TOP_K, PollCdcResp,
        PrepareTransactResp, TableMetricsSnapshot, TableStreamRecord, TransactWriteResp,
        VectorQueryResp, VectorSearchHit,
    },
    expr::{
        DeleteItemResp, GetItemResp, MAX_QUERY_LIMIT, PutItemResp, QueryResp, ScanResp,
        UpdateItemResp,
    },
    partition::PartitionId,
    schema::TableId,
};
use model::Result;

impl Writer<'_> {
    pub(crate) fn write_rpc_resp(&mut self, resp: &TableRpcResponse) -> Result<()> {
        match resp {
            TableRpcResponse::PutItem(r) => {
                self.u8(0);
                self.opt(r.attributes.as_ref(), Self::write_item)?;
            }
            TableRpcResponse::GetItem(r) => {
                self.u8(1);
                self.opt(r.item.as_ref(), Self::write_item)?;
            }
            TableRpcResponse::UpdateItem(r) => {
                self.u8(2);
                self.opt(r.attributes.as_ref(), Self::write_item)?;
            }
            TableRpcResponse::DeleteItem(r) => {
                self.u8(3);
                self.opt(r.attributes.as_ref(), Self::write_item)?;
            }
            TableRpcResponse::Query(r) => {
                self.u8(4);
                self.vec(&r.items, Self::write_item)?;
                self.opt(r.last_evaluated_key.as_ref(), Self::write_key)?;
                self.u32(r.scanned_count as u32);
            }
            TableRpcResponse::Scan(r) => {
                self.u8(5);
                self.vec(&r.items, Self::write_item)?;
                self.opt(r.last_evaluated_key.as_ref(), Self::write_key)?;
                self.u32(r.scanned_count as u32);
            }
            TableRpcResponse::BatchGet(r) => {
                self.u8(6);
                self.vec(&r.tables, |w, t| {
                    w.u64(t.table_id.0);
                    w.vec(&t.items, Self::write_item)?;
                    w.vec(&t.unprocessed_keys, Self::write_key)
                })?;
            }
            TableRpcResponse::BatchWrite(r) => {
                self.u8(7);
                self.write_batch_write_tables(&r.unprocessed)?;
            }
            TableRpcResponse::TransactWrite(r) => {
                self.u8(8);
                self.u64(r.committed_at_ms);
            }
            TableRpcResponse::PrepareTransact(r) => {
                self.u8(9);
                self.bool(r.prepared);
            }
            TableRpcResponse::Ack => self.u8(10),
            TableRpcResponse::VectorQuery(r) => {
                self.u8(11);
                self.vec(&r.hits, |w, hit| {
                    w.write_key(&hit.key)?;
                    w.opt(hit.item.as_ref(), Self::write_item)?;
                    w.f32(hit.score)
                })?;
                self.u32(r.probed_lists as u32);
            }
            TableRpcResponse::CompactVectors(r) => {
                self.u8(12);
                self.u64(r.compacted_vectors);
                self.u64(r.segment_bytes);
            }
            TableRpcResponse::TableSchema(s) => {
                s.validate()?;
                self.u8(13);
                self.write_schema(s)?;
            }
            TableRpcResponse::DirectorySnapshot(d) => {
                d.validate()?;
                self.u8(14);
                self.write_directory(d)?;
            }
            TableRpcResponse::PartitionRange(p) => {
                p.validate()?;
                self.u8(15);
                self.write_partition(p)?;
            }
            TableRpcResponse::PollCdc(r) => {
                self.u8(16);
                self.vec(&r.records, |w, rec| {
                    w.u64(rec.table_id.0);
                    w.u64(rec.partition_id.0);
                    w.u64(rec.sequence);
                    w.u64(rec.timestamp_ms);
                    w.u8(match rec.kind {
                        CdcEventKind::Insert => 0,
                        CdcEventKind::Modify => 1,
                        CdcEventKind::Remove => 2,
                    });
                    w.write_key(&rec.key)?;
                    w.opt(rec.old_image.as_ref(), Self::write_item)?;
                    w.opt(rec.new_image.as_ref(), Self::write_item)
                })?;
                self.u64(r.high_watermark);
            }
            TableRpcResponse::Metrics(m) => {
                self.u8(17);
                self.u64(m.table_id.0);
                self.u64(m.item_count);
                self.u64(m.total_bytes);
                self.u64(m.read_ops_total);
                self.u64(m.write_ops_total);
                self.u64(m.vector_queries_total);
                self.u64(m.cdc_events_pending);
                self.u64(m.captured_at_ms);
            }
            TableRpcResponse::HybridQuery(r) => {
                self.u8(18);
                self.write_hybrid_query_resp(r)?;
            }
            TableRpcResponse::MultiVectorQuery(r) => {
                self.u8(19);
                self.write_multi_vector_query_resp(r)?;
            }
        }
        Ok(())
    }
}

impl<'a> Reader<'a> {
    pub(crate) fn read_rpc_resp(&mut self) -> Result<TableRpcResponse> {
        let resp = match self.u8()? {
            0 => TableRpcResponse::PutItem(PutItemResp {
                attributes: self.opt(Self::read_item)?,
            }),
            1 => TableRpcResponse::GetItem(GetItemResp {
                item: self.opt(Self::read_item)?,
            }),
            2 => TableRpcResponse::UpdateItem(UpdateItemResp {
                attributes: self.opt(Self::read_item)?,
            }),
            3 => TableRpcResponse::DeleteItem(DeleteItemResp {
                attributes: self.opt(Self::read_item)?,
            }),
            4 => TableRpcResponse::Query(QueryResp {
                items: self.vec(MAX_QUERY_LIMIT, Self::read_item)?,
                last_evaluated_key: self.opt(Self::read_key)?,
                scanned_count: self.u32()? as usize,
            }),
            5 => TableRpcResponse::Scan(ScanResp {
                items: self.vec(MAX_QUERY_LIMIT, Self::read_item)?,
                last_evaluated_key: self.opt(Self::read_key)?,
                scanned_count: self.u32()? as usize,
            }),
            6 => TableRpcResponse::BatchGet(BatchGetResp {
                tables: self.vec(MAX_BATCH_GET_ITEMS, |r| {
                    Ok(BatchGetTableItems {
                        table_id: TableId(r.u64()?),
                        items: r.vec(MAX_BATCH_GET_ITEMS, Self::read_item)?,
                        unprocessed_keys: r.vec(MAX_BATCH_GET_ITEMS, Self::read_key)?,
                    })
                })?,
            }),
            7 => TableRpcResponse::BatchWrite(BatchWriteResp {
                unprocessed: self.read_batch_write_tables()?,
            }),
            8 => TableRpcResponse::TransactWrite(TransactWriteResp {
                committed_at_ms: self.u64()?,
            }),
            9 => TableRpcResponse::PrepareTransact(PrepareTransactResp {
                prepared: self.bool()?,
            }),
            10 => TableRpcResponse::Ack,
            11 => TableRpcResponse::VectorQuery(VectorQueryResp {
                hits: self.vec(MAX_VECTOR_TOP_K, |r| {
                    Ok(VectorSearchHit {
                        key: r.read_key()?,
                        item: r.opt(Self::read_item)?,
                        score: r.f32()?,
                    })
                })?,
                probed_lists: self.u32()? as usize,
            }),
            12 => TableRpcResponse::CompactVectors(CompactVectorsResp {
                compacted_vectors: self.u64()?,
                segment_bytes: self.u64()?,
            }),
            13 => {
                let s = self.read_schema()?;
                s.validate()?;
                TableRpcResponse::TableSchema(s)
            }
            14 => {
                let d = self.read_directory()?;
                d.validate()?;
                TableRpcResponse::DirectorySnapshot(d)
            }
            15 => {
                let p = self.read_partition()?;
                p.validate()?;
                TableRpcResponse::PartitionRange(p)
            }
            16 => TableRpcResponse::PollCdc(PollCdcResp {
                records: self.vec(MAX_CDC_POLL_LIMIT, |r| {
                    let table_id = TableId(r.u64()?);
                    let partition_id = PartitionId(r.u64()?);
                    let sequence = r.u64()?;
                    let timestamp_ms = r.u64()?;
                    let kind = match r.u8()? {
                        0 => CdcEventKind::Insert,
                        1 => CdcEventKind::Modify,
                        2 => CdcEventKind::Remove,
                        _ => return Err(corrupt("unknown CDC event kind tag")),
                    };
                    let key = r.read_key()?;
                    let old_image = r.opt(Self::read_item)?;
                    let new_image = r.opt(Self::read_item)?;
                    Ok(TableStreamRecord {
                        table_id,
                        partition_id,
                        sequence,
                        timestamp_ms,
                        kind,
                        key,
                        old_image,
                        new_image,
                    })
                })?,
                high_watermark: self.u64()?,
            }),
            17 => TableRpcResponse::Metrics(TableMetricsSnapshot {
                table_id: TableId(self.u64()?),
                item_count: self.u64()?,
                total_bytes: self.u64()?,
                read_ops_total: self.u64()?,
                write_ops_total: self.u64()?,
                vector_queries_total: self.u64()?,
                cdc_events_pending: self.u64()?,
                captured_at_ms: self.u64()?,
            }),
            18 => TableRpcResponse::HybridQuery(self.read_hybrid_query_resp()?),
            19 => TableRpcResponse::MultiVectorQuery(self.read_multi_vector_query_resp()?),
            _ => return Err(corrupt("unknown table RPC response tag")),
        };
        Ok(resp)
    }
}
