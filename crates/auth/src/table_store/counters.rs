//! Conditional counter-stripe updates and strongly-consistent batch reads on [`AuthTable`].

use super::{AuthRecordMutation, AuthTable, MAX_BATCH_GET_RETRIES};
use contracts::table::{
    AttributeValue, BatchGetReq, BatchGetTableKeys, ConditionExpr, Item, KeyScalar,
    MAX_BATCH_GET_ITEMS, TableKey, TransactWriteAction, TransactWriteReq, UpdateExpr,
};
use model::{Error, Result};
use std::collections::{BTreeMap, BTreeSet};

const COUNTER_SK: &str = "v1";
const COUNTER_ATTR: &str = "cnt";

/// Atomic conditional delta against a single striped counter row (`pk`, `sk = "v1"`).
///
/// Counter rows omit `key_bucket`/`full_key` so stripe updates never write-amplify
/// the `by_key` GSI partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CounterStripeUpdate {
    pub pk: String,
    pub delta: i64,
    /// Upper bound on pre-update `cnt` when `delta > 0` (`attribute_not_exists(cnt) OR cnt <= max_pre`).
    /// Ignored when `delta < 0`, which always enforces `cnt >= -delta`.
    pub max_pre: Option<u64>,
}

impl CounterStripeUpdate {
    pub(crate) fn increment(pk: impl Into<String>, max_pre: u64) -> Self {
        Self {
            pk: pk.into(),
            delta: 1,
            max_pre: Some(max_pre),
        }
    }

    pub(crate) fn decrement(pk: impl Into<String>) -> Self {
        Self {
            pk: pk.into(),
            delta: -1,
            max_pre: None,
        }
    }

    pub(crate) fn adjust(pk: impl Into<String>, delta: i64, max_pre: Option<u64>) -> Self {
        Self {
            pk: pk.into(),
            delta,
            max_pre,
        }
    }
}

impl AuthTable {
    fn counter_key(pk: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(pk.to_owned()),
            sk: Some(KeyScalar::String(COUNTER_SK.to_owned())),
        }
    }

    fn build_counter_action(
        &self,
        table_id: contracts::table::TableId,
        update: &CounterStripeUpdate,
    ) -> Result<TransactWriteAction> {
        if update.delta == 0 {
            return Err(Error::InvalidArgument(
                "counter stripe delta must be non-zero".into(),
            ));
        }
        let delta_i128 = i128::from(update.delta);
        let condition = if delta_i128 > 0 {
            update.max_pre.map(|bound| ConditionExpr {
                expression: format!(
                    "(attribute_not_exists({COUNTER_ATTR}) OR {COUNTER_ATTR} <= :max)"
                ),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":max".to_owned(),
                    AttributeValue::N(bound.to_string()),
                )]),
            })
        } else {
            Some(ConditionExpr {
                expression: format!("{COUNTER_ATTR} >= :min"),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":min".to_owned(),
                    AttributeValue::N((-delta_i128).to_string()),
                )]),
            })
        };
        Ok(TransactWriteAction::Update {
            table_id,
            key: Self::counter_key(&update.pk),
            update: UpdateExpr {
                expression: format!("ADD {COUNTER_ATTR} :delta"),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":delta".to_owned(),
                    AttributeValue::N(delta_i128.to_string()),
                )]),
            },
            condition,
        })
    }

    /// Atomically apply counter stripe updates and record mutations in one `TransactWriteReq`.
    pub(crate) fn apply_with_counters(
        &self,
        counters: &[CounterStripeUpdate],
        changes: &[AuthRecordMutation],
    ) -> Result<()> {
        if counters.is_empty() && changes.is_empty() {
            return Ok(());
        }
        let table_id = self.ensure_rw()?;
        let mut actions = Vec::with_capacity(counters.len() + changes.len());
        for counter in counters {
            actions.push(self.build_counter_action(table_id, counter)?);
        }
        for change in changes {
            let condition = self.build_condition(&change.condition);
            let action = match &change.value {
                Some(bytes) => TransactWriteAction::Put {
                    table_id,
                    item: self.build_item(&change.key, bytes, change.ttl_secs, change.epoch),
                    condition,
                },
                None => TransactWriteAction::Delete {
                    table_id,
                    key: self.table_key(&change.key),
                    condition,
                },
            };
            actions.push(action);
        }
        self.client.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })?;
        Ok(())
    }

    /// Fetch counter stripe values via strongly-consistent `BatchGet` chunks.
    ///
    /// Missing stripes are omitted from the returned map (callers treat missing as `0`).
    /// Fails closed on unprocessed keys or malformed/negative `cnt` values.
    pub(crate) fn load_counter_stripes(&self, pks: &[String]) -> Result<BTreeMap<String, u64>> {
        if pks.is_empty() {
            return Ok(BTreeMap::new());
        }
        let Some(table_id) = self.resolve_ro()? else {
            return Ok(BTreeMap::new());
        };

        let mut seen = BTreeSet::new();
        let mut unique_keys = Vec::with_capacity(pks.len());
        for pk in pks {
            if seen.insert(pk.as_str()) {
                unique_keys.push(Self::counter_key(pk));
            }
        }

        let mut out = BTreeMap::new();
        for chunk in unique_keys.chunks(MAX_BATCH_GET_ITEMS) {
            let mut pending = chunk.to_vec();
            for _attempt in 0..=MAX_BATCH_GET_RETRIES {
                let resp = self.client.tables().batch_get(&BatchGetReq {
                    tables: vec![BatchGetTableKeys {
                        table_id,
                        keys: pending,
                        consistent_read: true,
                        projection_expr: Some(format!("pk, {COUNTER_ATTR}")),
                        expr_attr_names: BTreeMap::new(),
                    }],
                })?;
                let mut next_pending = Vec::new();
                for table in resp.tables {
                    if table.table_id != table_id {
                        return Err(Error::Corruption(
                            "auth counter batch_get returned unexpected table_id".into(),
                        ));
                    }
                    for item in table.items {
                        let (pk, count) = Self::take_counter_row(item)?;
                        out.insert(pk, count);
                    }
                    next_pending.extend(table.unprocessed_keys);
                }
                if next_pending.is_empty() {
                    pending = Vec::new();
                    break;
                }
                pending = next_pending;
            }
            if !pending.is_empty() {
                return Err(Error::backend_message(
                    "auth counter batch_get left unprocessed keys",
                ));
            }
        }
        Ok(out)
    }

    fn take_counter_row(mut item: Item) -> Result<(String, u64)> {
        let pk = match item.remove("pk") {
            Some(AttributeValue::S(pk)) => pk,
            _ => {
                return Err(Error::Corruption(
                    "auth counter stripe missing string 'pk'".into(),
                ));
            }
        };
        let count = match item.remove(COUNTER_ATTR) {
            None => 0,
            Some(AttributeValue::N(raw)) => raw.parse::<u64>().map_err(|_| {
                Error::Corruption("auth counter stripe has invalid numeric 'cnt'".into())
            })?,
            _ => {
                return Err(Error::Corruption(
                    "auth counter stripe has non-numeric 'cnt'".into(),
                ));
            }
        };
        Ok((pk, count))
    }
}
