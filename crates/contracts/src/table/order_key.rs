//! Canonical lexicographically order-preserving byte, integer, and floating-point key encoders
//! shared by `crates/contracts/src/table` and `crates/rdb/src/storage/keys.rs`.

/// Encode an arbitrary byte slice into an order-preserving, prefix-free representation by
/// escaping `0x00` as `[0x00, 0xFF]` and terminating with `[0x00, 0x00]`.
pub fn encode_escaped_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    for &byte in bytes {
        if byte == 0x00 {
            out.extend_from_slice(&[0x00, 0xFF]);
        } else {
            out.push(byte);
        }
    }
    out.extend_from_slice(&[0x00, 0x00]);
}

/// Map a signed `i64` to an unsigned `u64` whose big-endian byte representation preserves
/// signed numeric ordering (`i64::MIN -> 0`, `0 -> 1 << 63`, `i64::MAX -> u64::MAX`).
#[inline]
pub const fn ordered_i64(value: i64) -> u64 {
    (value ^ i64::MIN) as u64
}

/// Map an IEEE-754 `f64` to an unsigned `u64` whose big-endian byte representation preserves
/// total numeric ordering (normalizing `-0.0` to `+0.0`).
#[inline]
pub fn ordered_f64(value: f64) -> u64 {
    let bits = if value == 0.0 {
        0.0f64.to_bits()
    } else {
        value.to_bits()
    };
    if (bits >> 63) != 0 {
        !bits
    } else {
        bits ^ (1u64 << 63)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_key_primitives_preserve_lexicographic_ordering() {
        let ints: Vec<[u8; 8]> = [i64::MIN, -100, -1, 0, 1, 42, i64::MAX]
            .into_iter()
            .map(|v| ordered_i64(v).to_be_bytes())
            .collect();
        for w in ints.windows(2) {
            assert!(w[0] < w[1]);
        }

        assert_eq!(ordered_f64(-0.0), ordered_f64(0.0));
        let floats: Vec<[u8; 8]> = [-100.5, -0.001, 0.0, 0.001, 100.5]
            .into_iter()
            .map(|v| ordered_f64(v).to_be_bytes())
            .collect();
        for w in floats.windows(2) {
            assert!(w[0] < w[1]);
        }

        let mut a = Vec::new();
        let mut b = Vec::new();
        encode_escaped_bytes(b"a\x00", &mut a);
        encode_escaped_bytes(b"a\x00a", &mut b);
        assert!(a < b);
    }
}
