use super::*;
use crate::{Error, Result};

#[test]
fn readers_cursor_and_sealed_blake3_frame_roundtrip_and_fail_closed() {
    assert_eq!(read_bytes::<3>(b"abc").unwrap(), *b"abc");
    assert!(matches!(read_bytes::<3>(b"ab"), Err(Error::Corruption(_))));
    assert!(matches!(
        read_bytes::<3>(b"abcd"),
        Err(Error::Corruption(_))
    ));
    let wide = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10u128;
    assert_eq!(read_u16_be(&0x1234u16.to_be_bytes()).unwrap(), 0x1234);
    assert_eq!(read_u16_le(&0x1234u16.to_le_bytes()).unwrap(), 0x1234);
    assert_eq!(
        read_u32_be(&0x1234_5678u32.to_be_bytes()).unwrap(),
        0x1234_5678
    );
    assert_eq!(
        read_u32_le(&0x1234_5678u32.to_le_bytes()).unwrap(),
        0x1234_5678
    );
    assert_eq!(
        read_u64_be(&0x0102_0304_0506_0708u64.to_be_bytes()).unwrap(),
        0x0102_0304_0506_0708
    );
    assert_eq!(
        read_u64_le(&0x0102_0304_0506_0708u64.to_le_bytes()).unwrap(),
        0x0102_0304_0506_0708
    );
    assert_eq!(
        (
            read_u128_be(&wide.to_be_bytes()).unwrap(),
            read_u128_le(&wide.to_le_bytes()).unwrap()
        ),
        (wide, wide)
    );
    assert!(
        read_u16_be(&[1]).is_err()
            && read_u16_le(&[1; 3]).is_err()
            && read_u32_be(&[1; 3]).is_err()
            && read_u32_le(&[1; 5]).is_err()
    );
    assert!(
        read_u64_be(&[1; 7]).is_err()
            && read_u64_le(&[1; 9]).is_err()
            && read_u128_be(&[1; 15]).is_err()
            && read_u128_le(&[1; 17]).is_err()
    );

    let mut buf = vec![7u8];
    buf.extend_from_slice(&0x1122u16.to_be_bytes());
    buf.extend_from_slice(&0x3344u16.to_le_bytes());
    buf.extend_from_slice(&0x5566_7788u32.to_be_bytes());
    buf.extend_from_slice(&0x99aa_bbccu32.to_le_bytes());
    buf.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
    buf.extend_from_slice(&0x1112_1314_1516_1718u64.to_le_bytes());
    let wide_le = 0x100f_0e0d_0c0b_0a09_0807_0605_0403_0201u128;
    buf.extend_from_slice(&wide.to_be_bytes());
    buf.extend_from_slice(&wide_le.to_le_bytes());
    buf.extend_from_slice(b"gamja");
    let mut c = ByteCursor::new(&buf);
    assert_eq!(
        (
            c.read_u8().unwrap(),
            c.read_u16_be().unwrap(),
            c.read_u16_le().unwrap()
        ),
        (7, 0x1122, 0x3344)
    );
    assert_eq!(
        (c.read_u32_be().unwrap(), c.read_u32_le().unwrap()),
        (0x5566_7788, 0x99aa_bbcc)
    );
    assert_eq!(
        (c.read_u64_be().unwrap(), c.read_u64_le().unwrap()),
        (0x0102_0304_0506_0708, 0x1112_1314_1516_1718)
    );
    assert_eq!(
        (
            c.read_u128_be().unwrap(),
            c.read_u128_le().unwrap(),
            c.read_str(5).unwrap()
        ),
        (wide, wide_le, "gamja")
    );
    assert!(c.is_empty() && c.finish().is_ok());
    assert!(matches!(
        ByteCursor::new(b"xy").finish(),
        Err(Error::Corruption(_))
    ));
    assert!(matches!(
        ByteCursor::new(b"x").read_u16_be(),
        Err(Error::Corruption(_))
    ));

    let (magic, body) = (b"GJTEST01", b"payload-bytes");
    let sealed = seal_blake3_frame(magic, body);
    let sw = seal_blake3_frame_with(magic, body.len(), |out| {
        out.extend_from_slice(body);
        Ok::<(), Error>(())
    })
    .unwrap();
    assert!(sealed == sw && sealed.len() == magic.len() + body.len() + BLAKE3_TRAILER_LEN);
    assert_eq!(
        verify_blake3_frame(&sealed, magic, body.len()).unwrap(),
        body
    );
    assert!(verify_blake3_frame(&sealed, magic, body.len() + 1).is_err());
    assert!(verify_blake3_frame(&sealed, b"BADMAGIC", 0).is_err());
    assert!(verify_blake3_frame(&sealed[..sealed.len() - 1], magic, 0).is_err());
    for off in [magic.len(), sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[off] ^= 0x81;
        assert!(matches!(
            verify_blake3_frame(&bad, magic, 0),
            Err(Error::Corruption(_))
        ));
    }
}

#[test]
fn checked_wire_lengths_succeed_within_bounds_and_fail_closed_on_overflow() {
    assert_eq!(checked_u16_len(0, "entries").unwrap(), 0);
    assert_eq!(
        checked_u16_len(usize::from(u16::MAX), "entries").unwrap(),
        u16::MAX
    );
    let u16_err = checked_u16_len(usize::from(u16::MAX) + 1, "entries").unwrap_err();
    assert!(matches!(u16_err, Error::InvalidArgument(_)));
    assert!(u16_err.to_string().contains("entries"));

    assert_eq!(checked_u32_len(0, "mutation").unwrap(), 0);
    assert_eq!(checked_u32_len(4096, "mutation").unwrap(), 4096);
    if usize::BITS > 32 {
        assert_eq!(
            checked_u32_len(u32::MAX as usize, "mutation").unwrap(),
            u32::MAX
        );
        let u32_err = checked_u32_len((u32::MAX as usize) + 1, "mutation").unwrap_err();
        assert!(matches!(u32_err, Error::InvalidArgument(_)));
        assert!(u32_err.to_string().contains("mutation"));
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SampleRecord {
    flag: bool,
    tag: u8,
    port_be: u16,
    port_le: u16,
    count_be: u32,
    count_le: u32,
    ts_be: u64,
    ts_le: u64,
    id_be: u128,
    id_le: u128,
    name: String,
    note: Option<String>,
    blob: Vec<u8>,
    big_text: String,
}

impl Encode for SampleRecord {
    fn encode(&self, w: &mut BinaryWriter) -> Result<()> {
        w.write_bool(self.flag);
        w.write_u8(self.tag);
        w.write_u16(self.port_be, Endian::Big);
        w.write_u16(self.port_le, Endian::Little);
        w.write_u32(self.count_be, Endian::Big);
        w.write_u32(self.count_le, Endian::Little);
        w.write_u64(self.ts_be, Endian::Big);
        w.write_u64(self.ts_le, Endian::Little);
        w.write_u128(self.id_be, Endian::Big);
        w.write_u128(self.id_le, Endian::Little);
        w.write_str_u16(&self.name, 64, "name", Endian::Little)?;
        w.write_opt_str_u16(self.note.as_deref(), 64, "note", Endian::Big)?;
        w.write_bytes_u32(&self.blob, 128, "blob", Endian::Little)?;
        w.write_str_u32(&self.big_text, 128, "big_text", Endian::Big)?;
        Ok(())
    }
}

impl Decode for SampleRecord {
    fn decode(r: &mut BinaryReader<'_>) -> Result<Self> {
        Ok(Self {
            flag: r.read_bool()?,
            tag: r.read_u8()?,
            port_be: r.read_u16(Endian::Big)?,
            port_le: r.read_u16(Endian::Little)?,
            count_be: r.read_u32(Endian::Big)?,
            count_le: r.read_u32(Endian::Little)?,
            ts_be: r.read_u64(Endian::Big)?,
            ts_le: r.read_u64(Endian::Little)?,
            id_be: r.read_u128_be()?,
            id_le: r.read_u128_le()?,
            name: r.read_str_u16(64, "name", Endian::Little)?.to_owned(),
            note: r
                .read_opt_str_u16(64, "note", Endian::Big)?
                .map(str::to_owned),
            blob: r.read_bytes_u32(128, "blob", Endian::Little)?.to_vec(),
            big_text: r.read_str_u32(128, "big_text", Endian::Big)?.to_owned(),
        })
    }
}

#[test]
fn encode_decode_traits_and_sealed_versioned_frames_roundtrip_and_reject_corruption() {
    let record = SampleRecord {
        flag: true,
        tag: 0x5A,
        port_be: 0x1234,
        port_le: 0x5678,
        count_be: 0x0102_0304,
        count_le: 0x0506_0708,
        ts_be: 0x1112_1314_1516_1718,
        ts_le: 0x2122_2324_2526_2728,
        id_be: 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff,
        id_le: 0xff00_ee11_dd22_cc33_bb44_aa55_9966_8877,
        name: "alpha".into(),
        note: Some("optional-note".into()),
        blob: vec![0xDE, 0xAD, 0xBE, 0xEF],
        big_text: "gamja-binary".into(),
    };

    let mut writer = BinaryWriter::new();
    record.encode(&mut writer).unwrap();
    let raw = writer.into_bytes();
    let mut reader = BinaryReader::new(&raw, "sample");
    let decoded = SampleRecord::decode(&mut reader).unwrap();
    reader.finish().unwrap();
    assert_eq!(decoded, record);

    // Truncated raw payload must fail closed at every cut point.
    for cut in 0..raw.len() {
        let mut r = BinaryReader::new(&raw[..cut], "sample");
        let res = SampleRecord::decode(&mut r).and_then(|v| {
            r.finish()?;
            Ok(v)
        });
        assert!(matches!(res, Err(Error::Corruption(_))));
    }

    // Trailing bytes must fail closed.
    let mut trailing = raw.clone();
    trailing.push(0x00);
    let mut r_trailing = BinaryReader::new(&trailing, "sample");
    let trailing_res = SampleRecord::decode(&mut r_trailing).and_then(|v| {
        r_trailing.finish()?;
        Ok(v)
    });
    assert!(matches!(trailing_res, Err(Error::Corruption(_))));

    // Sealed magic + version + BLAKE3 frame roundtrip (both endiannesses and None option).
    let mut none_record = record.clone();
    none_record.flag = false;
    none_record.note = None;
    for endian in [Endian::Big, Endian::Little] {
        let magic = b"GJSC";
        let sealed = encode_sealed_frame(magic, 3, endian, raw.len(), &none_record).unwrap();
        assert_eq!(
            decode_sealed_frame::<SampleRecord>(&sealed, magic, 3, endian, "sample").unwrap(),
            none_record
        );

        // Bad version (re-sealed with another version) must be rejected.
        let wrong_ver = encode_sealed_frame(magic, 4, endian, raw.len(), &none_record).unwrap();
        assert!(matches!(
            decode_sealed_frame::<SampleRecord>(&wrong_ver, magic, 3, endian, "sample"),
            Err(Error::Corruption(_))
        ));

        // Bad magic must be rejected.
        let mut bad_magic = sealed.clone();
        bad_magic[0] ^= 0xFF;
        assert!(matches!(
            decode_sealed_frame::<SampleRecord>(&bad_magic, magic, 3, endian, "sample"),
            Err(Error::Corruption(_))
        ));

        // Truncated frame must be rejected.
        assert!(matches!(
            decode_sealed_frame::<SampleRecord>(
                &sealed[..sealed.len() - 1],
                magic,
                3,
                endian,
                "sample"
            ),
            Err(Error::Corruption(_))
        ));

        // Corrupted body or BLAKE3 trailer byte must be rejected.
        for flip_at in [magic.len() + 2, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[flip_at] ^= 0x40;
            assert!(matches!(
                decode_sealed_frame::<SampleRecord>(&bad, magic, 3, endian, "sample"),
                Err(Error::Corruption(_))
            ));
        }
    }
}

#[test]
fn binary_writer_and_reader_enforce_bounds_headers_utf8_and_strict_tags() {
    let mut w = BinaryWriter::with_capacity(32);
    w.write_bytes(b"HDR1");
    w.write_u16(7, Endian::Big);
    assert!(matches!(
        w.write_bytes_u16(&[0u8; 9], 8, "payload", Endian::Big),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        w.write_bytes_u32(&[0u8; 9], 8, "payload", Endian::Little),
        Err(Error::InvalidArgument(_))
    ));
    w.write_str_u16("ok", 8, "name", Endian::Big).unwrap();
    let bytes = w.into_bytes();

    let mut r = BinaryReader::new(&bytes, "hdr-test");
    assert_eq!(r.read_header(b"HDR1", Endian::Big).unwrap(), 7);
    assert_eq!(r.read_str_u16(8, "name", Endian::Big).unwrap(), "ok");
    r.finish().unwrap();

    // Wrong header magic.
    let mut r_bad_magic = BinaryReader::new(&bytes, "hdr-test");
    assert!(matches!(
        r_bad_magic.read_header(b"NOPE", Endian::Big),
        Err(Error::Corruption(_))
    ));

    // Reader bound rejection on u16 & u32 lengths.
    let over_u16_bytes = 16u16.to_le_bytes();
    let mut over_u16 = BinaryReader::new(&over_u16_bytes, "bound-test");
    assert!(matches!(
        over_u16.read_len_u16(8, "items", Endian::Little),
        Err(Error::Corruption(_))
    ));
    let over_u32_bytes = 16u32.to_be_bytes();
    let mut over_u32 = BinaryReader::new(&over_u32_bytes, "bound-test");
    assert!(matches!(
        over_u32.read_len_u32(8, "items", Endian::Big),
        Err(Error::Corruption(_))
    ));

    // Invalid UTF-8 rejection.
    let mut bad_utf8_w = BinaryWriter::new();
    bad_utf8_w
        .write_bytes_u16(&[0xFF, 0xFE], 8, "utf8", Endian::Little)
        .unwrap();
    let bad_utf8 = bad_utf8_w.into_bytes();
    let mut r_utf8 = BinaryReader::new(&bad_utf8, "utf8-test");
    assert!(matches!(
        r_utf8.read_str_u16(8, "utf8", Endian::Little),
        Err(Error::Corruption(_))
    ));

    // Invalid bool and Option tags must fail closed.
    let mut r_bool = BinaryReader::new(&[2u8], "bool-test");
    assert!(matches!(r_bool.read_bool(), Err(Error::Corruption(_))));
    let mut r_opt = BinaryReader::new(&[2u8], "opt-test");
    assert!(matches!(
        r_opt.read_opt_str_u16(8, "opt", Endian::Little),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn checked_length_helpers_fail_closed_on_overflow() {
    assert_eq!(checked_u8_len(0, "f8").unwrap(), 0);
    assert_eq!(checked_u8_len(usize::from(u8::MAX), "f8").unwrap(), u8::MAX);
    assert!(matches!(
        checked_u8_len(usize::from(u8::MAX) + 1, "f8"),
        Err(Error::InvalidArgument(_))
    ));

    assert_eq!(
        checked_u16_len(usize::from(u16::MAX), "f16").unwrap(),
        u16::MAX
    );
    assert!(matches!(
        checked_u16_len(usize::from(u16::MAX) + 1, "f16"),
        Err(Error::InvalidArgument(_))
    ));

    assert_eq!(checked_u32_len(u32::MAX as usize, "f32").unwrap(), u32::MAX);
    #[cfg(target_pointer_width = "64")]
    assert!(matches!(
        checked_u32_len((u32::MAX as usize) + 1, "f32"),
        Err(Error::InvalidArgument(_))
    ));
}

#[test]
fn binary_writer_checked_length_widths_roundtrip_and_fail_closed_on_overflow() {
    let mut w = BinaryWriter::new();
    assert_eq!(w.write_len_u8(3, 8, "count8").unwrap(), 3);
    w.write_bytes_u8(b"abc", 8, "bytes8").unwrap();
    assert!(matches!(
        w.write_len_u8(9, 8, "count8"),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        w.write_len_u8(usize::from(u8::MAX) + 1, usize::MAX, "wide8"),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        w.write_len_u16(usize::from(u16::MAX) + 1, usize::MAX, "wide16", Endian::Big),
        Err(Error::InvalidArgument(_))
    ));
    #[cfg(target_pointer_width = "64")]
    assert!(matches!(
        w.write_len_u32(
            (u32::MAX as usize) + 1,
            usize::MAX,
            "wide32",
            Endian::Little
        ),
        Err(Error::InvalidArgument(_))
    ));

    let buf = w.into_bytes();
    let mut r = BinaryReader::new(&buf, "len-u8-test");
    assert_eq!(r.read_len_u8(8, "count8").unwrap(), 3);
    assert_eq!(r.read_bytes_u8(8, "bytes8").unwrap(), b"abc");
    r.finish().unwrap();

    let mut r_over = BinaryReader::new(&[10u8], "len-u8-over");
    assert!(matches!(
        r_over.read_len_u8(8, "count8"),
        Err(Error::Corruption(_))
    ));
}

#[test]
fn prefix_end_handles_ordinary_trailing_ff_all_ff_and_empty_slices() {
    assert_eq!(prefix_end(b""), None);
    assert_eq!(prefix_end(b"\xff"), None);
    assert_eq!(prefix_end(b"\xff\xff"), None);
    assert_eq!(prefix_end(b"\xff\xff\xff"), None);

    let cases: &[(&[u8], &[u8])] = &[
        (b"\x00", b"\x01"),
        (b"\x00\x00", b"\x00\x01"),
        (b"a", b"b"),
        (b"abc", b"abd"),
        (b"ab\xff", b"ac"),
        (b"a\xff\xff", b"b"),
        (b"\x00\xff", b"\x01"),
        (b"\xfe\xff", b"\xff"),
        (b"\xff\x00", b"\xff\x01"),
        (b"\xff\xfe\xff", b"\xff\xff"),
    ];
    for &(prefix, expected) in cases {
        let end = prefix_end(prefix).expect("non-all-0xFF prefix must have an exclusive end");
        assert_eq!(end.as_slice(), expected, "prefix={prefix:?}");
        assert!(prefix < end.as_slice());
        assert!(!end.starts_with(prefix));

        let mut extended = prefix.to_vec();
        extended.extend_from_slice(b"\xff\xff");
        assert!(extended.as_slice() < end.as_slice());
    }
}
