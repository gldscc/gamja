use crate::{
    AccessGuard, Error, Key, Range, Result, Value, backend,
    encoding::{self, Registry},
    transaction::{RawWriter, ReadContext, Source},
};
use std::{borrow::Borrow, marker::PhantomData, ops::RangeBounds, sync::Arc};

pub struct ReadOnlyTable<K: Key + 'static, V: Value + 'static> {
    inner: ReadTable<K, V>,
}
enum ReadTable<K: Key + 'static, V: Value + 'static> {
    File(redb::ReadOnlyTable<K, V>),
    Raw {
        context: Arc<ReadContext>,
        prefix: Arc<volume::Value>,
        registry: Registry,
    },
}
pub struct Table<'table, 'db, K: Key + 'static, V: Value + 'static> {
    inner: WriteTable<'table, 'db, K, V>,
}
enum WriteTable<'table, 'db, K: Key + 'static, V: Value + 'static> {
    File(redb::Table<'table, K, V>),
    Raw {
        writer: &'table RawWriter<'db>,
        index: usize,
        _types: PhantomData<(K, V)>,
    },
}

impl<K: Key + 'static, V: Value + 'static> ReadOnlyTable<K, V> {
    pub(crate) fn file(table: redb::ReadOnlyTable<K, V>) -> Self {
        Self {
            inner: ReadTable::File(table),
        }
    }
    pub(crate) fn raw(
        context: Arc<ReadContext>,
        prefix: Arc<volume::Value>,
        registry: Registry,
    ) -> Self {
        Self {
            inner: ReadTable::Raw {
                context,
                prefix,
                registry,
            },
        }
    }
    pub fn get<'k>(
        &self,
        key: impl Borrow<K::SelfType<'k>>,
    ) -> Result<Option<AccessGuard<'static, V>>> {
        match &self.inner {
            ReadTable::File(table) => Ok(table.get(key).map_err(backend)?.map(AccessGuard::file)),
            ReadTable::Raw {
                context,
                prefix,
                registry,
            } => {
                let bytes = K::as_bytes(key.borrow());
                let encoded = encoding::row_key(prefix.as_slice(), registry.key, bytes.as_ref())?;
                context
                    .snapshot
                    .get(&encoded)?
                    .map(|value| AccessGuard::raw_value(value, registry.value))
                    .transpose()
            }
        }
    }
    pub fn len(&self) -> Result<u64> {
        match &self.inner {
            ReadTable::File(table) => redb::ReadableTableMetadata::len(table).map_err(backend),
            ReadTable::Raw { registry, .. } => Ok(registry.rows),
        }
    }
    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }
    pub fn range<'k, KR>(
        &self,
        bounds: impl RangeBounds<KR> + 'k,
    ) -> Result<Range<'static, 'static, K, V>>
    where
        KR: Borrow<K::SelfType<'k>> + 'k,
    {
        match &self.inner {
            ReadTable::File(table) => Ok(Range::file(table.range(bounds).map_err(backend)?)),
            ReadTable::Raw {
                context,
                prefix,
                registry,
            } => Range::raw(
                Source::Read(context.clone()),
                prefix.clone(),
                registry.key,
                registry.value,
                bounds,
            ),
        }
    }
    pub fn iter(&self) -> Result<Range<'static, 'static, K, V>> {
        self.range::<K::SelfType<'static>>(..)
    }
}

impl<'table, 'db, K: Key + 'static, V: Value + 'static> Table<'table, 'db, K, V> {
    pub(crate) fn file(table: redb::Table<'table, K, V>) -> Self {
        Self {
            inner: WriteTable::File(table),
        }
    }
    pub(crate) fn raw(writer: &'table RawWriter<'db>, index: usize) -> Self {
        Self {
            inner: WriteTable::Raw {
                writer,
                index,
                _types: PhantomData,
            },
        }
    }
    pub fn get<'k>(&self, key: impl Borrow<K::SelfType<'k>>) -> Result<Option<AccessGuard<'_, V>>> {
        match &self.inner {
            WriteTable::File(table) => Ok(redb::ReadableTable::get(table, key)
                .map_err(backend)?
                .map(AccessGuard::file)),
            WriteTable::Raw { writer, index, .. } => {
                let tables = writer.tables.try_borrow().map_err(|_| borrowed())?;
                let state = &tables[*index];
                let bytes = K::as_bytes(key.borrow());
                let encoded = encoding::row_key(&state.prefix, state.registry.key, bytes.as_ref())?;
                writer
                    .transaction_ref()?
                    .get(&encoded)?
                    .map(|value| AccessGuard::raw_value(value, state.registry.value))
                    .transpose()
            }
        }
    }
    pub fn insert<'k, 'v>(
        &mut self,
        key: impl Borrow<K::SelfType<'k>>,
        value: impl Borrow<V::SelfType<'v>>,
    ) -> Result<Option<AccessGuard<'_, V>>> {
        match &mut self.inner {
            WriteTable::File(table) => Ok(table
                .insert(key, value)
                .map_err(backend)?
                .map(AccessGuard::file)),
            WriteTable::Raw { writer, index, .. } => {
                let mut tables = writer.tables.try_borrow_mut().map_err(|_| borrowed())?;
                let state = &mut tables[*index];
                let raw_key = K::as_bytes(key.borrow());
                let encoded =
                    encoding::row_key(&state.prefix, state.registry.key, raw_key.as_ref())?;
                let raw_value = V::as_bytes(value.borrow());
                let bytes = raw_value.as_ref();
                state.registry.value.validate(bytes)?;
                if bytes.len() > volume::tree::MAX_VALUE_BYTES {
                    return Err(Error::InvalidArgument(
                        "native table value exceeds page tree bound",
                    ));
                }
                let mut transaction = writer.transaction_ref()?;
                let old = transaction.get(&encoded)?;
                if let Some(old) = &old {
                    state.registry.value.validate(old.as_slice())?;
                }
                let rows = if old.is_none() {
                    state.registry.rows.checked_add(1).ok_or_else(|| {
                        Error::ResourceExhausted("native row count exhausted".into())
                    })?
                } else {
                    state.registry.rows
                };
                transaction.put(&encoded, bytes)?;
                if rows != state.registry.rows {
                    state.registry.rows = rows;
                    state.dirty = true;
                }
                old.map(|value| AccessGuard::raw_value(value, state.registry.value))
                    .transpose()
            }
        }
    }
    pub fn remove<'k>(
        &mut self,
        key: impl Borrow<K::SelfType<'k>>,
    ) -> Result<Option<AccessGuard<'_, V>>> {
        match &mut self.inner {
            WriteTable::File(table) => {
                Ok(table.remove(key).map_err(backend)?.map(AccessGuard::file))
            }
            WriteTable::Raw { writer, index, .. } => {
                let mut tables = writer.tables.try_borrow_mut().map_err(|_| borrowed())?;
                let state = &mut tables[*index];
                let raw_key = K::as_bytes(key.borrow());
                let encoded =
                    encoding::row_key(&state.prefix, state.registry.key, raw_key.as_ref())?;
                let mut transaction = writer.transaction_ref()?;
                let old = transaction.get(&encoded)?;
                if let Some(old) = &old {
                    state.registry.value.validate(old.as_slice())?;
                    let rows = state
                        .registry
                        .rows
                        .checked_sub(1)
                        .ok_or_else(|| encoding::corrupt("native row count underflow"))?;
                    transaction.delete(&encoded)?;
                    state.registry.rows = rows;
                    state.dirty = true;
                }
                old.map(|value| AccessGuard::raw_value(value, state.registry.value))
                    .transpose()
            }
        }
    }
    pub fn len(&self) -> Result<u64> {
        match &self.inner {
            WriteTable::File(table) => redb::ReadableTableMetadata::len(table).map_err(backend),
            WriteTable::Raw { writer, index, .. } => {
                Ok(writer.tables.try_borrow().map_err(|_| borrowed())?[*index]
                    .registry
                    .rows)
            }
        }
    }
    pub fn is_empty(&self) -> Result<bool> {
        Ok(self.len()? == 0)
    }
    pub fn range<'k, KR>(&self, bounds: impl RangeBounds<KR> + 'k) -> Result<Range<'_, 'db, K, V>>
    where
        KR: Borrow<K::SelfType<'k>> + 'k,
    {
        match &self.inner {
            WriteTable::File(table) => Ok(Range::file(
                redb::ReadableTable::range(table, bounds).map_err(backend)?,
            )),
            WriteTable::Raw { writer, index, .. } => {
                let tables = writer.tables.try_borrow().map_err(|_| borrowed())?;
                let state = &tables[*index];
                let prefix = Arc::new(writer.transaction_ref()?.retain_bytes(&state.prefix)?);
                Range::raw(
                    Source::Write(writer),
                    prefix,
                    state.registry.key,
                    state.registry.value,
                    bounds,
                )
            }
        }
    }
    pub fn iter(&self) -> Result<Range<'_, 'db, K, V>> {
        self.range::<K::SelfType<'static>>(..)
    }
}
impl<K: Key + 'static, V: Value + 'static> Drop for Table<'_, '_, K, V> {
    fn drop(&mut self) {
        if let WriteTable::Raw { writer, index, .. } = &self.inner
            && let Ok(mut tables) = writer.tables.try_borrow_mut()
        {
            tables[*index].opened = false;
        }
    }
}
fn borrowed() -> Error {
    Error::ResourceExhausted("native table registry is borrowed".into())
}
