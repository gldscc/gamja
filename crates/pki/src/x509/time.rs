use super::der::der_tlv;
use der::Tag;
use model::{
    Error, Result,
    time::{UtcDateTime, parse_asn1_generalized_time, parse_asn1_utctime},
};

pub(super) fn encode_asn1_time(unix_secs: u64) -> Result<Vec<u8>> {
    let dt = UtcDateTime::from_unix_secs(unix_secs);
    if (1950..=2049).contains(&dt.year) {
        // RFC 5280 §4.1.2.5.1: UTCTime YYMMDDHHMMSSZ (tag 0x17)
        let s = format!(
            "{:02}{:02}{:02}{:02}{:02}{:02}Z",
            dt.year % 100,
            dt.month,
            dt.day,
            dt.hour,
            dt.minute,
            dt.second
        );
        Ok(der_tlv(0x17, s.as_bytes()))
    } else if (2050..=9999).contains(&dt.year) {
        // RFC 5280 §4.1.2.5.2: GeneralizedTime YYYYMMDDHHMMSSZ (tag 0x18)
        let s = format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}Z",
            dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second
        );
        Ok(der_tlv(0x18, s.as_bytes()))
    } else {
        Err(Error::InvalidArgument(
            "certificate timestamp outside X.509 range".into(),
        ))
    }
}

pub(super) fn parse_asn1_time(tag: Tag, raw: &[u8]) -> Result<u64> {
    let text = std::str::from_utf8(raw).map_err(|_| Error::Unauthorized)?;
    if tag == Tag::UtcTime {
        parse_asn1_utctime(text)
    } else if tag == Tag::GeneralizedTime {
        parse_asn1_generalized_time(text)
    } else {
        Err(Error::Unauthorized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asn1_time_parser_rejects_invalid_calendar_dates_and_accepts_leap_day() {
        assert_eq!(
            parse_asn1_time(Tag::UtcTime, b"240229000000Z").unwrap(),
            1_709_164_800
        );
        assert_eq!(
            parse_asn1_time(Tag::GeneralizedTime, b"20520229000000Z").unwrap(),
            2_592_777_600
        );

        for (tag, bad) in [
            (Tag::UtcTime, b"250229000000Z".as_slice()),
            (Tag::UtcTime, b"250231000000Z".as_slice()),
            (Tag::UtcTime, b"250431000000Z".as_slice()),
            (Tag::UtcTime, b"250001000000Z".as_slice()),
            (Tag::UtcTime, b"251301000000Z".as_slice()),
            (Tag::GeneralizedTime, b"20250229000000Z".as_slice()),
            (Tag::GeneralizedTime, b"20250231000000Z".as_slice()),
            (Tag::GeneralizedTime, b"20250431000000Z".as_slice()),
        ] {
            assert!(
                parse_asn1_time(tag, bad).is_err(),
                "expected rejection for {:?}",
                std::str::from_utf8(bad)
            );
        }
    }
}
