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
        let _ = V::try_from_bytes(value.as_slice())?;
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
        let _ = V::try_from_bytes(&scan.entries[0].1)?;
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
            let _ = V::try_from_bytes(&bytes[..length])?;
            Ok(Self {
                inner: Cell::Number {
                    _key: key,
                    bytes,
                    length,
                },
                _value: PhantomData,
            })
        } else {
            let _ = V::try_from_bytes(raw)?;
            Ok(Self {
                inner: Cell::Key { key, prefix },
                _value: PhantomData,
            })
        }
    }

    pub fn try_value(&self) -> Result<V::SelfType<'_>> {
        match &self.inner {
            Cell::Value(value) => V::try_from_bytes(value.as_slice()),
            Cell::Row(scan) => V::try_from_bytes(&scan.entries[0].1),
            Cell::Key { key, prefix } => V::try_from_bytes(&key.as_slice()[*prefix..]),
            Cell::Number { bytes, length, .. } => V::try_from_bytes(&bytes[..*length]),
        }
    }

    pub fn value(&self) -> V::SelfType<'_> {
        match self.try_value() {
            Ok(value) => value,
            Err(err) => unreachable!(
                "AccessGuard bytes were validated via Value::try_from_bytes on construction: {err}"
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use volume::{Limits, Store, device::Group};

    #[test]
    fn access_guard_rejects_corrupted_numeric_lengths_and_invalid_utf8() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::new(
            Group::create_image(dir.path().join("guard.img"), 16 << 20).unwrap(),
            Limits::default(),
        )
        .unwrap();
        let snap = store.snapshot().unwrap();
        let retain = |bytes: &[u8]| snap.retain_bytes(bytes).unwrap();

        assert!(matches!(
            AccessGuard::<u64>::raw_value(retain(&[1, 2, 3]), Kind::U64),
            Err(Error::Corruption(_))
        ));

        assert!(matches!(
            AccessGuard::<u32>::raw_value(retain(&42u64.to_le_bytes()), Kind::U64),
            Err(Error::Corruption(_))
        ));

        assert!(matches!(
            AccessGuard::<&str>::raw_value(retain(&[0xff, 0xfe]), Kind::String),
            Err(Error::Corruption(_))
        ));

        let bad_key = Arc::new(retain(&[b'p', 0xff, 0xfe]));
        assert!(matches!(
            AccessGuard::<&str>::raw_key(bad_key, 1, Kind::String),
            Err(Error::Corruption(_))
        ));

        let ok = AccessGuard::<u64>::raw_value(retain(&77u64.to_le_bytes()), Kind::U64).unwrap();
        assert_eq!(ok.try_value().unwrap(), 77);
        assert_eq!(ok.value(), 77);
    }
}
