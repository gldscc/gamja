//! Canonical finite decimal parser, comparison, and order-preserving key byte encoding.

use model::{Error, Result};
use std::cmp::Ordering;

/// Maximum string length for a decimal number literal (`N` or `Ns`).
pub const MAX_NUMBER_STR_BYTES: usize = 128;

/// Maximum decimal exponent magnitude supported by canonical number encoding.
pub const MAX_NUMBER_EXPONENT: i32 = 100_000;

/// Compare two decimal number strings numerically without floating-point loss.
pub fn cmp_number_str(a: &str, b: &str) -> Result<Ordering> {
    Ok(CanonicalNumber::parse(a)?.cmp(&CanonicalNumber::parse(b)?))
}

/// Encode a decimal number string into an order-preserving, prefix-free byte representation.
pub fn encode_canonical_number(raw: &str, out: &mut Vec<u8>) -> Result<()> {
    CanonicalNumber::parse(raw)?.encode_order_bytes(out);
    Ok(())
}

pub(crate) fn encode_escaped_bytes(bytes: &[u8], out: &mut Vec<u8>) {
    for &byte in bytes {
        if byte == 0x00 {
            out.extend_from_slice(&[0x00, 0xFF]);
        } else {
            out.push(byte);
        }
    }
    out.extend_from_slice(&[0x00, 0x00]);
}

/// Normalized finite base-10 scientific representation `sign * 0.<digits> * 10^exponent`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CanonicalNumber {
    negative: bool,
    exponent: i32,
    digits: Vec<u8>,
}

impl CanonicalNumber {
    pub(crate) fn parse(raw: &str) -> Result<Self> {
        if raw.is_empty() || raw.len() > MAX_NUMBER_STR_BYTES || !raw.is_ascii() {
            return Err(Error::InvalidArgument(
                "number must be 1..=128 ASCII characters".into(),
            ));
        }
        let bytes = raw.as_bytes();
        let mut idx = 0usize;
        let negative = match bytes[0] {
            b'-' => {
                idx += 1;
                true
            }
            b'+' => {
                idx += 1;
                false
            }
            _ => false,
        };
        let rest = &raw[idx..];
        let (mantissa, exp_part) = match rest.find(['e', 'E']) {
            Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
            None => (rest, None),
        };
        if mantissa.is_empty() {
            return Err(Error::InvalidArgument("invalid decimal mantissa".into()));
        }
        let (int_part, frac_part) = match mantissa.find('.') {
            Some(pos) => (&mantissa[..pos], Some(&mantissa[pos + 1..])),
            None => (mantissa, None),
        };
        if int_part.is_empty() && frac_part.is_none_or(str::is_empty) {
            return Err(Error::InvalidArgument(
                "decimal mantissa lacks digits".into(),
            ));
        }
        if !int_part.bytes().all(|b| b.is_ascii_digit())
            || frac_part.is_some_and(|f| !f.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err(Error::InvalidArgument(
                "decimal mantissa contains non-digits".into(),
            ));
        }
        let explicit_exp: i32 = match exp_part {
            Some(exp) => exp
                .parse::<i32>()
                .map_err(|_| Error::InvalidArgument("invalid decimal exponent".into()))?,
            None => 0,
        };

        let mut all_digits = Vec::with_capacity(int_part.len() + frac_part.map_or(0, str::len));
        all_digits.extend_from_slice(int_part.as_bytes());
        if let Some(frac) = frac_part {
            all_digits.extend_from_slice(frac.as_bytes());
        }
        let Some(first_nonzero) = all_digits.iter().position(|&b| b != b'0') else {
            return Ok(Self {
                negative: false,
                exponent: 0,
                digits: Vec::new(),
            });
        };
        let Some(last_nonzero) = all_digits.iter().rposition(|&b| b != b'0') else {
            return Ok(Self {
                negative: false,
                exponent: 0,
                digits: Vec::new(),
            });
        };
        let digits = all_digits[first_nonzero..=last_nonzero].to_vec();
        let shift = (int_part.len() as i32) - (first_nonzero as i32);
        let exponent = explicit_exp
            .checked_add(shift)
            .filter(|e| (-MAX_NUMBER_EXPONENT..=MAX_NUMBER_EXPONENT).contains(e))
            .ok_or(Error::InvalidArgument(
                "decimal exponent out of bounds".into(),
            ))?;
        Ok(Self {
            negative,
            exponent,
            digits,
        })
    }

    fn is_zero(&self) -> bool {
        self.digits.is_empty()
    }

    pub(crate) fn canonical_key(&self) -> (bool, i32, Vec<u8>) {
        (self.negative, self.exponent, self.digits.clone())
    }

    pub(crate) fn encode_order_bytes(&self, out: &mut Vec<u8>) {
        if self.is_zero() {
            out.push(0x02);
            return;
        }
        if self.negative {
            out.push(0x01);
            let exp_bits = ((self.exponent as u32) ^ 0x8000_0000).to_be_bytes();
            for byte in exp_bits {
                out.push(byte ^ 0xFF);
            }
            for &digit in &self.digits {
                out.push(digit ^ 0xFF);
            }
            out.push(0xFF);
        } else {
            out.push(0x03);
            let exp_bits = ((self.exponent as u32) ^ 0x8000_0000).to_be_bytes();
            out.extend_from_slice(&exp_bits);
            out.extend_from_slice(&self.digits);
            out.push(0x00);
        }
    }
}

impl Ord for CanonicalNumber {
    fn cmp(&self, other: &Self) -> Ordering {
        match (self.is_zero(), other.is_zero()) {
            (true, true) => return Ordering::Equal,
            (true, false) => {
                return if other.negative {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
            (false, true) => {
                return if self.negative {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
            (false, false) => {}
        }
        match (self.negative, other.negative) {
            (true, false) => return Ordering::Less,
            (false, true) => return Ordering::Greater,
            _ => {}
        }
        let mag_ord = self
            .exponent
            .cmp(&other.exponent)
            .then_with(|| self.digits.cmp(&other.digits));
        if self.negative {
            mag_ord.reverse()
        } else {
            mag_ord
        }
    }
}

impl PartialOrd for CanonicalNumber {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
