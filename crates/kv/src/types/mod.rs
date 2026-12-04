use crate::{Error, Result};
use std::{
    fmt::{self, Debug, Display, Formatter},
    marker::PhantomData,
};

/// On-disk type identifier persisted in `KVT1` table registries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeName(&'static str);

impl TypeName {
    pub const fn new(name: &'static str) -> Self {
        Self(name)
    }

    pub const fn name(&self) -> &'static str {
        self.0
    }
}

/// Typed value stored in a native `kv` table.
pub trait Value: Debug {
    type SelfType<'a>: Debug + 'a
    where
        Self: 'a;

    type AsBytes<'a>: AsRef<[u8]> + 'a
    where
        Self: 'a;

    fn try_from_bytes<'a>(data: &'a [u8]) -> Result<Self::SelfType<'a>>
    where
        Self: 'a;

    fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'b;

    fn type_name() -> TypeName;
}

/// Typed key stored in a native `kv` table.
pub trait Key: Value {}

/// Name and static key/value schema of a typed table.
pub struct TableDefinition<'a, K: Key + 'static, V: Value + 'static> {
    name: &'a str,
    _key: PhantomData<K>,
    _value: PhantomData<V>,
}

impl<'a, K: Key + 'static, V: Value + 'static> TableDefinition<'a, K, V> {
    pub const fn new(name: &'a str) -> Self {
        assert!(!name.is_empty());
        Self {
            name,
            _key: PhantomData,
            _value: PhantomData,
        }
    }

    pub const fn name(&self) -> &'a str {
        self.name
    }
}

impl<K: Key + 'static, V: Value + 'static> Clone for TableDefinition<'_, K, V> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K: Key + 'static, V: Value + 'static> Copy for TableDefinition<'_, K, V> {}

impl<K: Key + 'static, V: Value + 'static> Debug for TableDefinition<'_, K, V> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("TableDefinition")
            .field("name", &self.name)
            .field("key", &K::type_name().name())
            .field("value", &V::type_name().name())
            .finish()
    }
}

impl<K: Key + 'static, V: Value + 'static> Display for TableDefinition<'_, K, V> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}<{}, {}>",
            self.name,
            K::type_name().name(),
            V::type_name().name()
        )
    }
}

macro_rules! le_numeric_type {
    ($ty:ty, $name:literal) => {
        impl Value for $ty {
            type SelfType<'a> = $ty;
            type AsBytes<'a>
                = [u8; std::mem::size_of::<$ty>()]
            where
                Self: 'a;

            fn try_from_bytes<'a>(data: &'a [u8]) -> Result<Self::SelfType<'a>>
            where
                Self: 'a,
            {
                let bytes: [u8; std::mem::size_of::<$ty>()] = data.try_into().map_err(|_| {
                    Error::corruption(concat!("invalid ", $name, " byte length in kv value"))
                })?;
                Ok(<$ty>::from_le_bytes(bytes))
            }

            fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
            where
                Self: 'b,
            {
                value.to_le_bytes()
            }

            fn type_name() -> TypeName {
                TypeName::new($name)
            }
        }

        impl Key for $ty {}
    };
}

le_numeric_type!(u32, "u32");
le_numeric_type!(u64, "u64");
le_numeric_type!(u128, "u128");

impl Value for &str {
    type SelfType<'a>
        = &'a str
    where
        Self: 'a;

    type AsBytes<'a>
        = &'a [u8]
    where
        Self: 'a;

    fn try_from_bytes<'a>(data: &'a [u8]) -> Result<Self::SelfType<'a>>
    where
        Self: 'a,
    {
        std::str::from_utf8(data)
            .map_err(|_| Error::corruption("invalid UTF-8 bytes in kv &str value"))
    }

    fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'b,
    {
        value.as_bytes()
    }

    fn type_name() -> TypeName {
        TypeName::new("&str")
    }
}

impl Key for &str {}

impl Value for &[u8] {
    type SelfType<'a>
        = &'a [u8]
    where
        Self: 'a;

    type AsBytes<'a>
        = &'a [u8]
    where
        Self: 'a;

    fn try_from_bytes<'a>(data: &'a [u8]) -> Result<Self::SelfType<'a>>
    where
        Self: 'a,
    {
        Ok(data)
    }

    fn as_bytes<'a, 'b: 'a>(value: &'a Self::SelfType<'b>) -> Self::AsBytes<'a>
    where
        Self: 'b,
    {
        value
    }

    fn type_name() -> TypeName {
        TypeName::new("&[u8]")
    }
}

impl Key for &[u8] {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numeric_try_from_bytes_roundtrips_and_rejects_corrupted_lengths() {
        assert_eq!(u32::try_from_bytes(&42u32.to_le_bytes()).unwrap(), 42);
        assert_eq!(u64::try_from_bytes(&99u64.to_le_bytes()).unwrap(), 99);
        assert_eq!(u128::try_from_bytes(&123u128.to_le_bytes()).unwrap(), 123);

        for bad in [&[][..], &[1, 2, 3], &[1, 2, 3, 4, 5]] {
            assert!(matches!(
                u32::try_from_bytes(bad),
                Err(Error::Corruption(_))
            ));
        }
        for bad in [&[][..], &[0; 7], &[0; 9]] {
            assert!(matches!(
                u64::try_from_bytes(bad),
                Err(Error::Corruption(_))
            ));
        }
        for bad in [&[][..], &[0; 8], &[0; 15], &[0; 17]] {
            assert!(matches!(
                u128::try_from_bytes(bad),
                Err(Error::Corruption(_))
            ));
        }
    }

    #[test]
    fn str_try_from_bytes_roundtrips_and_rejects_invalid_utf8() {
        assert_eq!(
            <&str>::try_from_bytes("감자-kv".as_bytes()).unwrap(),
            "감자-kv"
        );
        assert_eq!(<&str>::try_from_bytes(b"").unwrap(), "");
        for bad in [&[0xff, 0xfe][..], &[0xea, 0xb0], &[0xc3, 0x28]] {
            assert!(matches!(
                <&str>::try_from_bytes(bad),
                Err(Error::Corruption(_))
            ));
        }
        assert_eq!(
            <&[u8]>::try_from_bytes(&[0xff, 0xfe]).unwrap(),
            &[0xff, 0xfe]
        );
    }
}
