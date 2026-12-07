use crate::{Error, Result, Value, encoding::Kind, transaction::ScanBatch};
use std::{marker::PhantomData, sync::Arc};

pub struct AccessGuard<V: Value + 'static> {
    inner: Cell,
    _value: PhantomData<V>,
}

enum Cell {
    Value(volume::Value),
    Row {
        scan: ScanBatch,
        index: usize,
    },
    Key {
        backing: KeyBacking,
        prefix: usize,
    },
    Inline {
        bytes: [u8; 16],
        length: usize,
    },
    Number {
        _backing: KeyBacking,
        bytes: [u8; 16],
        length: usize,
    },
}

enum KeyBacking {
    Value(Arc<volume::Value>),
    Scan { scan: ScanBatch, index: usize },
}

impl KeyBacking {
    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Value(value) => value.as_slice(),
            Self::Scan { scan, index } => &scan.entries()[*index].0,
        }
    }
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

    pub(crate) fn raw_inline(raw: &[u8], kind: Kind) -> Result<Self> {
        kind.validate(raw)?;
        if raw.len() > 16 {
            return Err(Error::corruption(
                "invalid inline native table value length",
            ));
        }
        let _ = V::try_from_bytes(raw)?;
        let mut bytes = [0u8; 16];
        bytes[..raw.len()].copy_from_slice(raw);
        Ok(Self {
            inner: Cell::Inline {
                bytes,
                length: raw.len(),
            },
            _value: PhantomData,
        })
    }

    pub(crate) fn raw_row(scan: ScanBatch, index: usize, kind: Kind) -> Result<Self> {
        let (_, value) = scan
            .entries()
            .get(index)
            .ok_or_else(|| Error::corruption("native range returned invalid row index"))?;
        kind.validate(value)?;
        let _ = V::try_from_bytes(value)?;
        Ok(Self {
            inner: Cell::Row { scan, index },
            _value: PhantomData,
        })
    }

    pub(crate) fn raw_key(key: Arc<volume::Value>, prefix: usize, kind: Kind) -> Result<Self> {
        Self::raw_key_from_backing(KeyBacking::Value(key), prefix, kind)
    }

    pub(crate) fn raw_scan_key(
        scan: ScanBatch,
        index: usize,
        prefix: usize,
        kind: Kind,
    ) -> Result<Self> {
        if index >= scan.entries().len() {
            return Err(Error::corruption("native range returned invalid key index"));
        }
        Self::raw_key_from_backing(KeyBacking::Scan { scan, index }, prefix, kind)
    }

    fn raw_key_from_backing(backing: KeyBacking, prefix: usize, kind: Kind) -> Result<Self> {
        let raw = backing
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
                    _backing: backing,
                    bytes,
                    length,
                },
                _value: PhantomData,
            })
        } else {
            let _ = V::try_from_bytes(raw)?;
            Ok(Self {
                inner: Cell::Key { backing, prefix },
                _value: PhantomData,
            })
        }
    }

    pub fn try_value(&self) -> Result<V::SelfType<'_>> {
        match &self.inner {
            Cell::Value(value) => V::try_from_bytes(value.as_slice()),
            Cell::Inline { bytes, length } => V::try_from_bytes(&bytes[..*length]),
            Cell::Row { scan, index } => V::try_from_bytes(&scan.entries()[*index].1),
            Cell::Key { backing, prefix } => V::try_from_bytes(&backing.as_slice()[*prefix..]),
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

        let mut tx = store.begin_write().unwrap();
        let mut k0 = b"p".to_vec();
        k0.extend_from_slice(&10u64.to_be_bytes());
        let mut k1 = b"p".to_vec();
        k1.extend_from_slice(&20u64.to_be_bytes());
        tx.put(&k0, b"alpha").unwrap();
        tx.put(&k1, b"beta").unwrap();
        tx.commit().unwrap();

        let snap2 = store.snapshot().unwrap();
        let scan = ScanBatch::Volume(Arc::new(snap2.scan(None, 8).unwrap()));
        assert_eq!(scan.entries().len(), 2);
        let gk0 = AccessGuard::<u64>::raw_scan_key(scan.clone(), 0, 1, Kind::U64).unwrap();
        let gv0 = AccessGuard::<&str>::raw_row(scan.clone(), 0, Kind::String).unwrap();
        let gk1 = AccessGuard::<u64>::raw_scan_key(scan.clone(), 1, 1, Kind::U64).unwrap();
        let gv1 = AccessGuard::<&str>::raw_row(scan.clone(), 1, Kind::String).unwrap();
        assert_eq!((gk0.value(), gv0.value()), (10, "alpha"));
        assert_eq!((gk1.value(), gv1.value()), (20, "beta"));
        assert!(matches!(
            AccessGuard::<u64>::raw_scan_key(scan.clone(), 2, 1, Kind::U64),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            AccessGuard::<&str>::raw_row(scan, 2, Kind::String),
            Err(Error::Corruption(_))
        ));
    }
}
