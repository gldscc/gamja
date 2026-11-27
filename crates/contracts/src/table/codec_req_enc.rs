//! Binary wire encoder for `TableRpcRequest`.

use super::{
    codec::{TableRpcRequest, Writer},
    dto::{BatchWriteOp, BatchWriteTableOps, TransactWriteAction},
    expr::ReturnValues,
    item::AttributeValue,
    schema::MAX_PARTITION_BOUNDARY_BYTES,
};
use model::{Error, Result};
use std::collections::BTreeMap;

impl Writer<'_> {
    fn write_names_map(&mut self, map: &BTreeMap<String, String>) -> Result<()> {
        self.u32(map.len() as u32);
        for (k, v) in map {
            self.str(k)?;
            self.str(v)?;
        }
        Ok(())
    }

    fn write_expr_parts(
        &mut self,
        expr: &str,
        names: &BTreeMap<String, String>,
        values: &BTreeMap<String, AttributeValue>,
    ) -> Result<()> {
        self.str(expr)?;
        self.write_names_map(names)?;
        self.u32(values.len() as u32);
        for (k, v) in values {
            self.str(k)?;
            self.write_attr(v, 0)?;
        }
        Ok(())
    }

    fn write_rv(&mut self, rv: ReturnValues) {
        self.u8(match rv {
            ReturnValues::None => 0,
            ReturnValues::AllOld => 1,
            ReturnValues::AllNew => 2,
            ReturnValues::UpdatedOld => 3,
            ReturnValues::UpdatedNew => 4,
        });
    }

    pub(crate) fn write_tx_action(&mut self, act: &TransactWriteAction) -> Result<()> {
        match act {
            TransactWriteAction::ConditionCheck {
                table_id,
                key,
                condition,
            } => {
                self.u8(0);
                self.u64(table_id.0);
                self.write_key(key)?;
                self.write_expr_parts(
                    &condition.expression,
                    &condition.expr_attr_names,
                    &condition.expr_attr_values,
                )?;
            }
            TransactWriteAction::Put {
                table_id,
                item,
                condition,
            } => {
                self.u8(1);
                self.u64(table_id.0);
                self.write_item(item)?;
                self.opt(condition.as_ref(), |w, c| {
                    w.write_expr_parts(&c.expression, &c.expr_attr_names, &c.expr_attr_values)
                })?;
            }
            TransactWriteAction::Update {
                table_id,
                key,
                update,
                condition,
            } => {
                self.u8(2);
                self.u64(table_id.0);
                self.write_key(key)?;
                self.write_expr_parts(
                    &update.expression,
                    &update.expr_attr_names,
                    &update.expr_attr_values,
                )?;
                self.opt(condition.as_ref(), |w, c| {
                    w.write_expr_parts(&c.expression, &c.expr_attr_names, &c.expr_attr_values)
                })?;
            }
            TransactWriteAction::Delete {
                table_id,
                key,
                condition,
            } => {
                self.u8(3);
                self.u64(table_id.0);
                self.write_key(key)?;
                self.opt(condition.as_ref(), |w, c| {
                    w.write_expr_parts(&c.expression, &c.expr_attr_names, &c.expr_attr_values)
                })?;
            }
        }
        Ok(())
    }

    pub(crate) fn write_batch_write_tables(&mut self, tables: &[BatchWriteTableOps]) -> Result<()> {
        self.vec(tables, |w, t| {
            w.u64(t.table_id.0);
            w.vec(&t.ops, |w, op| match op {
                BatchWriteOp::Put(item) => {
                    w.u8(0);
                    w.write_item(item)
                }
                BatchWriteOp::Delete(key) => {
                    w.u8(1);
                    w.write_key(key)
                }
            })
        })
    }

    pub(crate) fn write_rpc_req(&mut self, req: &TableRpcRequest) -> Result<()> {
        match req {
            TableRpcRequest::PutItem(r) => {
                r.validate()?;
                self.u8(0);
                self.u64(r.table_id.0);
                self.write_item(&r.item)?;
                self.opt(r.condition.as_ref(), |w, c| {
                    w.write_expr_parts(&c.expression, &c.expr_attr_names, &c.expr_attr_values)
                })?;
                self.write_rv(r.return_values);
            }
            TableRpcRequest::GetItem(r) => {
                r.validate()?;
                self.u8(1);
                self.u64(r.table_id.0);
                self.write_key(&r.key)?;
                self.bool(r.consistent_read);
                self.opt(r.projection_expr.as_deref(), |w, p| w.str(p))?;
                self.write_names_map(&r.expr_attr_names)?;
            }
            TableRpcRequest::UpdateItem(r) => {
                r.validate()?;
                self.u8(2);
                self.u64(r.table_id.0);
                self.write_key(&r.key)?;
                self.write_expr_parts(
                    &r.update.expression,
                    &r.update.expr_attr_names,
                    &r.update.expr_attr_values,
                )?;
                self.opt(r.condition.as_ref(), |w, c| {
                    w.write_expr_parts(&c.expression, &c.expr_attr_names, &c.expr_attr_values)
                })?;
                self.write_rv(r.return_values);
            }
            TableRpcRequest::DeleteItem(r) => {
                r.validate()?;
                self.u8(3);
                self.u64(r.table_id.0);
                self.write_key(&r.key)?;
                self.opt(r.condition.as_ref(), |w, c| {
                    w.write_expr_parts(&c.expression, &c.expr_attr_names, &c.expr_attr_values)
                })?;
                self.write_rv(r.return_values);
            }
            TableRpcRequest::Query(r) => {
                r.validate()?;
                self.u8(4);
                self.u64(r.table_id.0);
                self.opt(r.index_name.as_deref(), |w, s| w.str(s))?;
                self.write_expr_parts(
                    &r.key_condition.expression,
                    &r.key_condition.expr_attr_names,
                    &r.key_condition.expr_attr_values,
                )?;
                self.opt(r.filter.as_ref(), |w, f| {
                    w.write_expr_parts(&f.expression, &f.expr_attr_names, &f.expr_attr_values)
                })?;
                self.opt(r.projection_expr.as_deref(), |w, s| w.str(s))?;
                self.bool(r.consistent_read);
                self.bool(r.scan_index_forward);
                self.u32(r.limit as u32);
                self.opt(r.exclusive_start_key.as_ref(), Self::write_key)?;
            }
            TableRpcRequest::Scan(r) => {
                r.validate()?;
                self.u8(5);
                self.u64(r.table_id.0);
                self.opt(r.index_name.as_deref(), |w, s| w.str(s))?;
                self.opt(r.filter.as_ref(), |w, f| {
                    w.write_expr_parts(&f.expression, &f.expr_attr_names, &f.expr_attr_values)
                })?;
                self.opt(r.projection_expr.as_deref(), |w, s| w.str(s))?;
                self.bool(r.consistent_read);
                self.u32(r.segment);
                self.u32(r.total_segments);
                self.u32(r.limit as u32);
                self.opt(r.exclusive_start_key.as_ref(), Self::write_key)?;
            }
            TableRpcRequest::BatchGet(r) => {
                r.validate()?;
                self.u8(6);
                self.vec(&r.tables, |w, t| {
                    w.u64(t.table_id.0);
                    w.vec(&t.keys, Self::write_key)?;
                    w.bool(t.consistent_read);
                    w.opt(t.projection_expr.as_deref(), |w, s| w.str(s))?;
                    w.write_names_map(&t.expr_attr_names)
                })?;
            }
            TableRpcRequest::BatchWrite(r) => {
                r.validate()?;
                self.u8(7);
                self.write_batch_write_tables(&r.tables)?;
            }
            TableRpcRequest::TransactWrite(r) => {
                r.validate()?;
                self.u8(8);
                self.opt(r.client_request_token.as_deref(), |w, s| w.str(s))?;
                self.vec(&r.items, Self::write_tx_action)?;
            }
            TableRpcRequest::PrepareTransact(r) => {
                r.validate()?;
                self.u8(9);
                self.buf.extend_from_slice(&r.tx_id.0);
                self.u64(r.partition_id.0);
                self.write_tx_action(&r.action)?;
            }
            TableRpcRequest::CommitTransact(r) => {
                r.tx_id.validate()?;
                r.partition_id.validate()?;
                self.u8(10);
                self.buf.extend_from_slice(&r.tx_id.0);
                self.u64(r.partition_id.0);
            }
            TableRpcRequest::AbortTransact(r) => {
                r.tx_id.validate()?;
                r.partition_id.validate()?;
                self.u8(11);
                self.buf.extend_from_slice(&r.tx_id.0);
                self.u64(r.partition_id.0);
            }
            TableRpcRequest::VectorQuery(r) => {
                r.validate()?;
                self.u8(12);
                self.u64(r.table_id.0);
                self.str(&r.index_name)?;
                self.opt(r.partition_key.as_ref(), |w, pk| w.write_attr(pk, 0))?;
                self.vec(&r.vector, |w, &f| w.f32(f))?;
                self.u32(r.top_k as u32);
                self.opt(r.nprobe.as_ref(), |w, &n| {
                    w.u32(n as u32);
                    Ok(())
                })?;
                self.opt(r.oversample.as_ref(), |w, &o| {
                    w.u32(o as u32);
                    Ok(())
                })?;
                self.opt(r.filter.as_ref(), |w, f| {
                    w.write_expr_parts(&f.expression, &f.expr_attr_names, &f.expr_attr_values)
                })?;
                self.bool(r.consistent_read);
                self.bool(r.include_vector);
                self.bool(r.include_item);
            }
            TableRpcRequest::CompactVectors(r) => {
                r.validate()?;
                self.u8(13);
                self.u64(r.table_id.0);
                self.str(&r.index_name)?;
                self.opt(r.partition_id.as_ref(), |w, pid| {
                    w.u64(pid.0);
                    Ok(())
                })?;
            }
            TableRpcRequest::GetTableSchema(id) => {
                id.validate()?;
                self.u8(14);
                self.u64(id.0);
            }
            TableRpcRequest::GetTableSchemaByName(name) => {
                self.u8(15);
                self.str(name.as_str())?;
            }
            TableRpcRequest::GetDirectory(id) => {
                id.validate()?;
                self.u8(16);
                self.u64(id.0);
            }
            TableRpcRequest::RouteKey { table_id, pk_bytes } => {
                table_id.validate()?;
                if pk_bytes.len() > MAX_PARTITION_BOUNDARY_BYTES {
                    return Err(Error::InvalidArgument("route key exceeds 2048 bytes"));
                }
                self.u8(17);
                self.u64(table_id.0);
                self.bytes(pk_bytes)?;
            }
            TableRpcRequest::PollCdc(r) => {
                r.validate()?;
                self.u8(18);
                self.u64(r.table_id.0);
                self.u64(r.partition_id.0);
                self.u64(r.after_sequence);
                self.u32(r.limit as u32);
            }
            TableRpcRequest::AckCdc(r) => {
                r.validate()?;
                self.u8(19);
                self.u64(r.table_id.0);
                self.u64(r.partition_id.0);
                self.u64(r.up_to_sequence);
            }
            TableRpcRequest::GetMetrics(id) => {
                id.validate()?;
                self.u8(20);
                self.u64(id.0);
            }
            TableRpcRequest::HybridQuery(r) => {
                self.u8(21);
                self.write_hybrid_query_req(r)?;
            }
            TableRpcRequest::MultiVectorQuery(r) => {
                self.u8(22);
                self.write_multi_vector_query_req(r)?;
            }
        }
        Ok(())
    }
}
