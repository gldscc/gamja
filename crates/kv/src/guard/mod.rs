use crate::{
    Result, Value,
    encoding::{Kind, corrupt},
};
use std::sync::Arc;

pub struct AccessGuard<'a, V: Value + 'static> {
    inner: Cell<'a, V>,
}
enum Cell<'a, V: Value + 'static> {
    File(redb::AccessGuard<'a, V>),
    Value(volume::Value),
    Row(Arc<volume::Scan>),
    Key {
        key: Arc<volume::Value>,
        prefix: usize,
    },
    Number {
        _key: Arc<volume::Value>,
        bytes: [u8; 16],
        length: usize,
    },
}

impl<'a, V: Value + 'static> AccessGuard<'a, V> {
    pub(crate) fn file(value: redb::AccessGuard<'a, V>) -> Self {
        Self {
            inner: Cell::File(value),
        }
    }
    pub(crate) fn raw_value(value: volume::Value, kind: Kind) -> Result<Self> {
        kind.validate(value.as_slice())?;
        Ok(Self {
            inner: Cell::Value(value),
        })
    }
    pub(crate) fn raw_row(scan: Arc<volume::Scan>, kind: Kind) -> Result<Self> {
        if scan.entries.len() != 1 {
            return Err(corrupt("native range returned invalid row count"));
        }
        kind.validate(&scan.entries[0].1)?;
        Ok(Self {
            inner: Cell::Row(scan),
        })
    }
    pub(crate) fn raw_key(key: Arc<volume::Value>, prefix: usize, kind: Kind) -> Result<Self> {
        let raw = key
            .as_slice()
            .get(prefix..)
            .ok_or_else(|| corrupt("native key prefix exceeds row length"))?;
        kind.validate(raw)?;
        if kind.numeric() {
            let length = raw.len();
            let mut bytes = [0; 16];
            for (to, from) in bytes[..length].iter_mut().zip(raw.iter().rev()) {
                *to = *from;
            }
            Ok(Self {
                inner: Cell::Number {
                    _key: key,
                    bytes,
                    length,
                },
            })
        } else {
            Ok(Self {
                inner: Cell::Key { key, prefix },
            })
        }
    }
    pub fn value(&self) -> V::SelfType<'_> {
        match &self.inner {
            Cell::File(value) => value.value(),
            Cell::Value(value) => V::from_bytes(value.as_slice()),
            Cell::Row(scan) => V::from_bytes(&scan.entries[0].1),
            Cell::Key { key, prefix } => V::from_bytes(&key.as_slice()[*prefix..]),
            Cell::Number { bytes, length, .. } => V::from_bytes(&bytes[..*length]),
        }
    }
}
