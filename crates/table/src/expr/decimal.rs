//! Exact base-10 decimal arithmetic for DynamoDB `UpdateExpression` `+` / `-` operations.

use contracts::table::{MAX_NUMBER_STR_BYTES, encode_canonical_number};
use model::{Error, Result};
use std::cmp::Ordering;

#[derive(Clone)]
struct ParsedDecimal {
    negative: bool,
    // Value is (-1)^negative * int_digits * 10^scale
    digits: Vec<u8>,
    scale: i32,
}

fn parse_decimal(raw: &str) -> Result<ParsedDecimal> {
    let mut check = Vec::new();
    encode_canonical_number(raw, &mut check)?;
    let bytes = raw.as_bytes();
    let (negative, rest) = match bytes[0] {
        b'-' => (true, &raw[1..]),
        b'+' => (false, &raw[1..]),
        _ => (false, raw),
    };
    let (mantissa, exp_str) = match rest.find(['e', 'E']) {
        Some(pos) => (&rest[..pos], Some(&rest[pos + 1..])),
        None => (rest, None),
    };
    let exp: i32 = match exp_str {
        Some(s) => s
            .parse::<i32>()
            .map_err(|_| Error::InvalidArgument("invalid decimal exponent".into()))?,
        None => 0,
    };
    let (int_part, frac_part) = match mantissa.find('.') {
        Some(pos) => (&mantissa[..pos], Some(&mantissa[pos + 1..])),
        None => (mantissa, None),
    };
    let frac_len = frac_part.map_or(0, str::len) as i32;
    let mut digits = Vec::with_capacity(int_part.len() + frac_part.map_or(0, str::len));
    for b in int_part
        .bytes()
        .chain(frac_part.into_iter().flat_map(|f| f.bytes()))
    {
        digits.push(b - b'0');
    }
    Ok(ParsedDecimal {
        negative,
        digits,
        scale: exp - frac_len,
    })
}

/// Exact base-10 decimal addition (`a + b` or `a - b`).
pub fn decimal_add(a_raw: &str, b_raw: &str, subtract: bool) -> Result<String> {
    let a = parse_decimal(a_raw)?;
    let mut b = parse_decimal(b_raw)?;
    if subtract {
        b.negative = !b.negative;
    }
    let min_scale = a.scale.min(b.scale);
    let shift_a = (a.scale - min_scale) as usize;
    let shift_b = (b.scale - min_scale) as usize;
    if shift_a > 256 || shift_b > 256 {
        return Err(Error::InvalidArgument(
            "decimal arithmetic exponent spread exceeds 256 digits".into(),
        ));
    }
    let da = scale_digits(&a.digits, shift_a);
    let db = scale_digits(&b.digits, shift_b);

    let (res_neg, res_digits) = if a.negative == b.negative {
        (a.negative, add_unsigned(&da, &db))
    } else {
        match cmp_unsigned(&da, &db) {
            Ordering::Equal => return Ok("0".to_owned()),
            Ordering::Greater => (a.negative, sub_unsigned(&da, &db)),
            Ordering::Less => (b.negative, sub_unsigned(&db, &da)),
        }
    };
    format_scaled_decimal(res_neg, &res_digits, min_scale)
}

fn scale_digits(digits: &[u8], trailing_zeros: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(digits.len() + trailing_zeros);
    out.extend_from_slice(digits);
    out.resize(digits.len() + trailing_zeros, 0);
    strip_leading_zeros(out)
}

fn strip_leading_zeros(mut digits: Vec<u8>) -> Vec<u8> {
    let first = digits.iter().position(|&d| d != 0).unwrap_or(digits.len());
    digits.drain(..first);
    digits
}

fn cmp_unsigned(a: &[u8], b: &[u8]) -> Ordering {
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn add_unsigned(a: &[u8], b: &[u8]) -> Vec<u8> {
    let max_len = a.len().max(b.len());
    let mut out = Vec::with_capacity(max_len + 1);
    let mut carry = 0u8;
    for i in 0..max_len {
        let da = if i < a.len() { a[a.len() - 1 - i] } else { 0 };
        let db = if i < b.len() { b[b.len() - 1 - i] } else { 0 };
        let sum = da + db + carry;
        out.push(sum % 10);
        carry = sum / 10;
    }
    if carry > 0 {
        out.push(carry);
    }
    out.reverse();
    strip_leading_zeros(out)
}

fn sub_unsigned(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len());
    let mut borrow = 0i8;
    for i in 0..a.len() {
        let da = a[a.len() - 1 - i] as i8;
        let db = if i < b.len() {
            b[b.len() - 1 - i] as i8
        } else {
            0
        };
        let mut diff = da - db - borrow;
        if diff < 0 {
            diff += 10;
            borrow = 1;
        } else {
            borrow = 0;
        }
        out.push(diff as u8);
    }
    out.reverse();
    strip_leading_zeros(out)
}

fn format_scaled_decimal(negative: bool, digits: &[u8], mut scale: i32) -> Result<String> {
    if digits.is_empty() {
        return Ok("0".to_owned());
    }
    let mut end = digits.len();
    while end > 0 && digits[end - 1] == 0 {
        end -= 1;
        scale += 1;
    }
    let trimmed = &digits[..end];
    let ascii: String = trimmed.iter().map(|&d| (b'0' + d) as char).collect();
    let sign = if negative { "-" } else { "" };

    let out = if scale == 0 {
        format!("{sign}{ascii}")
    } else if scale > 0 && (scale as usize) <= 16 {
        format!("{sign}{ascii}{}", "0".repeat(scale as usize))
    } else if scale < 0 && ((-scale) as usize) < ascii.len() {
        let split = ascii.len() - ((-scale) as usize);
        format!("{sign}{}.{}", &ascii[..split], &ascii[split..])
    } else if scale < 0 && ((-scale) as usize) <= 32 {
        let zeros = "0".repeat((-scale) as usize - ascii.len());
        format!("{sign}0.{zeros}{ascii}")
    } else {
        format!("{sign}{ascii}e{scale}")
    };

    if out.len() > MAX_NUMBER_STR_BYTES {
        return Err(Error::InvalidArgument(
            "arithmetic result exceeds max number string length".into(),
        ));
    }
    let mut check = Vec::new();
    encode_canonical_number(&out, &mut check)?;
    Ok(out)
}
