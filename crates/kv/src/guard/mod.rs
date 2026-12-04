use crate::{Error, Result, Value, encoding::Kind};
use std::{marker::PhantomData, sync::Arc};

pub struct AccessGuard<V: Value + 'static> {
    inner: Cell,
    _value: PhantomData<V>,
}

enum Cell {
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

impl<V: Value + 'static> AccessGuard<V> {
    pub(crate) fn raw_value(value: volume::Value, kind: Kind) -> Result<Self> {
        kind.validate(value.as_slice())?;
        Ok(Self {
            inner: Cell::Value(value),
            _value: PhantomData,
        })
    }

    pub(crate) fn raw_row(scan: Arc<volume::Scan>, kind: Kind) -> Result<Self> {
        if scan.entries.len() != 1 {
            return Err(Error::corruption("native range returned invalid row count"));
        }
        kind.validate(&scan.entries[0].1)?;
        Ok(Self {
            inner: Cell::Row(scan),
            _value: PhantomData,
        })
    }

    pub(crate) fn raw_key(key: Arc<volume::Value>, prefix: usize, kind: Kind) -> Result<Self> {
        let raw = key
            .as_slice()
            .get(prefix..)
            .ok_or_else(|| Error::corruption("native key prefix exceeds row length"))?;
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
                _value: PhantomData,
            })
        } else {
            Ok(Self {
                inner: Cell::Key { key, prefix },
                _value: PhantomData,
            })
        }
    }

    pub fn value(&self) -> V::SelfType<'_> {
        match &self.inner {
            Cell::Value(value) => V::from_bytes(value.as_slice()),
            Cell::Row(scan) => V::from_bytes(&scan.entries[0].1),
            Cell::Key { key, prefix } => V::from_bytes(&key.as_slice()[*prefix..]),
            Cell::Number { bytes, length, .. } => V::from_bytes(&bytes[..*length]),
        }
    }
}
