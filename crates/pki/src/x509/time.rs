use super::der::der_tlv;
use der::Tag;
use model::{Error, Result};

/// Convert UNIX seconds to UTC `(year, month, day, hour, minute, second)` (Howard Hinnant algorithm).
fn unix_secs_to_utc(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let rem = (secs % 86_400) as u32;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);
    (year, m as u32, d as u32, hour, minute, second)
}

/// Inverse of `unix_secs_to_utc`: UTC `(year, month, day, hour, minute, second)` -> UNIX seconds.
fn utc_to_unix_secs(year: i64, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Result<u64> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 59
        || year < 1970
    {
        return Err(Error::InvalidArgument("invalid ASN.1 UTC timestamp".into()));
    }
    let y = year - i64::from(month <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = u64::from(month);
    let d = u64::from(day);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    if days < 0 {
        return Err(Error::InvalidArgument(
            "timestamp precedes UNIX epoch".into(),
        ));
    }
    Ok((days as u64) * 86_400 + u64::from(hour) * 3600 + u64::from(min) * 60 + u64::from(sec))
}

pub(super) fn encode_asn1_time(unix_secs: u64) -> Result<Vec<u8>> {
    let (year, month, day, hour, minute, second) = unix_secs_to_utc(unix_secs);
    if (1950..=2049).contains(&year) {
        // RFC 5280 §4.1.2.5.1: UTCTime YYMMDDHHMMSSZ (tag 0x17)
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            year % 100,
            month,
            day,
            hour,
            minute,
            second
        );
        Ok(der_tlv(0x17, s.as_bytes()))
    } else if (2050..=9999).contains(&year) {
        // RFC 5280 §4.1.2.5.2: GeneralizedTime YYYYMMDDHHMMSSZ (tag 0x18)
        let s = format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z");
        Ok(der_tlv(0x18, s.as_bytes()))
    } else {
        Err(Error::InvalidArgument(
            "certificate timestamp outside X.509 range".into(),
        ))
    }
}

pub(super) fn parse_asn1_time(tag: Tag, raw: &[u8]) -> Result<u64> {
    let text = std::str::from_utf8(raw).map_err(|_| Error::Unauthorized)?;
    let parse_u32 = |s: &str| s.parse::<u32>().map_err(|_| Error::Unauthorized);
    if tag == Tag::UtcTime && text.len() == 13 && text.ends_with('Z') {
        let yy = i64::from(parse_u32(&text[0..2])?);
        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
        let month = parse_u32(&text[2..4])?;
        let day = parse_u32(&text[4..6])?;
        let hour = parse_u32(&text[6..8])?;
        let min = parse_u32(&text[8..10])?;
        let sec = parse_u32(&text[10..12])?;
        utc_to_unix_secs(year, month, day, hour, min, sec)
    } else if tag == Tag::GeneralizedTime && text.len() == 15 && text.ends_with('Z') {
        let year = i64::from(parse_u32(&text[0..4])?);
        let month = parse_u32(&text[4..6])?;
        let day = parse_u32(&text[6..8])?;
        let hour = parse_u32(&text[8..10])?;
        let min = parse_u32(&text[10..12])?;
        let sec = parse_u32(&text[12..14])?;
        utc_to_unix_secs(year, month, day, hour, min, sec)
    } else {
        Err(Error::Unauthorized)
    }
}
