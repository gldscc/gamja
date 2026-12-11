use super::*;

const TABLE_ID: TableId = TableId(0x0102_0304_0506_0708);
const INDEX_ID: u32 = 0x1122_332f;
const DOC_ID: u32 = 0x8090_a0b0;
const SEQUENCE: u64 = 0xf102_0304_0506_0708;

#[test]
fn table_and_index_keys_match_golden_bytes() -> Result<()> {
    let pk = KeyScalar::String("p/".into());
    let sk = KeyScalar::Binary(vec![0, 0xff]);
    let key = TableKey {
        pk,
        sk: Some(sk.clone()),
    };
    assert_eq!(
        table_prefix(TABLE_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08"
    );
    assert_eq!(global_meta_key(b"x")?, b"\x82tbl/\0\0\0\0\0\0\0\0/meta/x");
    assert_eq!(
        row_key(TABLE_ID, &key)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/row/\x10p/\0\0/\x30\0\xff\xff\0\0",
    );
    assert_eq!(
        lsi_key(TABLE_ID, INDEX_ID, &key.pk, &sk, &sk)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/lsi/\x11\x22\x33//\x10p/\0\0/\x30\0\xff\xff\0\0/\x30\0\xff\xff\0\0",
    );
    assert_eq!(
        gsi_key(TABLE_ID, INDEX_ID, &key.pk, None, &key)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/gsi/\x11\x22\x33//\x10p/\0\0//\x10p/\0\0/\x30\0\xff\xff\0\0",
    );
    Ok(())
}

#[test]
fn vector_keys_match_golden_bytes() -> Result<()> {
    let key = TableKey {
        pk: KeyScalar::String("p".into()),
        sk: None,
    };
    assert_eq!(
        vec_delta_key(TABLE_ID, INDEX_ID, &key)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/vec_delta/\x11\x22\x33//\x10p\0\0/",
    );
    assert_eq!(
        vec_list_extent_key(TABLE_ID, INDEX_ID, DOC_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/vec_list/\x11\x22\x33//\x80\x90\xa0\xb0",
    );
    assert_eq!(
        vec_raw_extent_key(TABLE_ID, INDEX_ID, DOC_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/vec_raw/\x11\x22\x33//\x80\x90\xa0\xb0",
    );
    assert_eq!(
        spfresh_dir_key(TABLE_ID, INDEX_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/meta/spfresh_dir/\x11\x22\x33/",
    );
    assert_eq!(
        spfresh_map_key(TABLE_ID, INDEX_ID, b"\x10p\0\0")?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/meta/spfresh_map/\x11\x22\x33//\x10p\0\0",
    );
    assert_eq!(
        spfresh_id_key(TABLE_ID, INDEX_ID, SEQUENCE)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/meta/spfresh_id/\x11\x22\x33//\xf1\x02\x03\x04\x05\x06\x07\x08",
    );
    Ok(())
}

fn assert_fixed_suffix<T: std::fmt::Debug + PartialEq>(
    encoded: Vec<u8>,
    golden: &[u8],
    value: T,
    decode: impl Fn(&[u8]) -> Result<T>,
) -> Result<()> {
    assert_eq!(encoded, golden);
    assert_eq!(decode(golden)?, value);
    for len in 0..golden.len() {
        assert!(
            matches!(decode(&golden[..len]), Err(Error::Corruption(_))),
            "truncated {golden:?} at {len}"
        );
    }
    let mut malformed = golden.to_vec();
    malformed.push(0);
    assert!(
        matches!(decode(&malformed), Err(Error::Corruption(_))),
        "trailing byte in {golden:?}"
    );
    malformed.pop();
    malformed[5] ^= 1;
    assert!(
        matches!(decode(&malformed), Err(Error::Corruption(_))),
        "wrong table ID in {golden:?}"
    );
    Ok(())
}

#[test]
fn hybrid_fixed_suffix_keys_match_golden_bytes_and_reject_malformed_keys() -> Result<()> {
    assert_fixed_suffix(
        doc_key_by_id(TABLE_ID, DOC_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/meta/doc_key/\x80\x90\xa0\xb0",
        DOC_ID,
        |key| decode_doc_key_id(TABLE_ID, key),
    )?;
    assert_fixed_suffix(
        sparse_doc_key(TABLE_ID, INDEX_ID, DOC_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/meta/sparse_doc/\x11\x22\x33//\x80\x90\xa0\xb0",
        DOC_ID,
        |key| decode_sparse_doc_id(TABLE_ID, INDEX_ID, key),
    )?;
    assert_fixed_suffix(
        sparse_extent_key(TABLE_ID, INDEX_ID, 31)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/svec/\x11\x22\x33//\0\0\0\x1f",
        31,
        |key| decode_sparse_extent_bucket_id(TABLE_ID, INDEX_ID, key),
    )?;
    assert_fixed_suffix(
        payload_doc_key(TABLE_ID, DOC_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/payload_doc/\x80\x90\xa0\xb0",
        DOC_ID,
        |key| decode_payload_doc_id(TABLE_ID, key),
    )?;
    assert_fixed_suffix(
        mv_extent_key(TABLE_ID, INDEX_ID, DOC_ID)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/mv/\x11\x22\x33//\x80\x90\xa0\xb0",
        DOC_ID,
        |key| decode_mv_extent_doc_id(TABLE_ID, INDEX_ID, key),
    )?;
    let sparse = sparse_doc_key(TABLE_ID, INDEX_ID, DOC_ID)?;
    assert!(matches!(
        decode_sparse_doc_id(TABLE_ID, INDEX_ID + 1, &sparse),
        Err(Error::Corruption(_))
    ));
    let payload = payload_doc_key(TABLE_ID, DOC_ID)?;
    assert!(matches!(
        decode_doc_key_id(TABLE_ID, &payload),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn sequence_suffix_keys_match_golden_bytes_and_reject_malformed_keys() -> Result<()> {
    assert_fixed_suffix(
        cdc_key(TABLE_ID, SEQUENCE)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/cdc/\xf1\x02\x03\x04\x05\x06\x07\x08",
        SEQUENCE,
        |key| decode_cdc_key(TABLE_ID, key),
    )?;
    assert_fixed_suffix(
        mig_release_key(TABLE_ID, SEQUENCE)?,
        b"\x82tbl/\x01\x02\x03\x04\x05\x06\x07\x08/mig_rel/\xf1\x02\x03\x04\x05\x06\x07\x08",
        SEQUENCE,
        |key| decode_mig_release_key(TABLE_ID, key),
    )
}

#[test]
fn physical_key_limit_includes_the_entire_prefix() -> Result<()> {
    use volume::tree::MAX_KEY_BYTES;

    let cases = [
        (
            meta_prefix(TABLE_ID)?,
            meta_key as fn(TableId, &[u8]) -> Result<Vec<u8>>,
        ),
        (doc_map_prefix(TABLE_ID)?, doc_map_key),
        (
            spfresh_map_prefix(TABLE_ID, INDEX_ID)?,
            |table_id, bytes| spfresh_map_key(table_id, INDEX_ID, bytes),
        ),
    ];
    for (prefix, encode) in cases {
        let mut suffix = vec![b'x'; MAX_KEY_BYTES - prefix.len()];
        let key = encode(TABLE_ID, &suffix)?;
        assert_eq!(key.len(), MAX_KEY_BYTES);
        assert!(key.starts_with(&prefix));
        assert!(key.ends_with(&suffix));
        suffix.push(b'x');
        assert!(matches!(
            encode(TABLE_ID, &suffix),
            Err(Error::InvalidArgument(_))
        ));
    }
    Ok(())
}

#[test]
fn user_table_keys_reject_the_reserved_global_table_id() {
    let invalid = TableId(0);
    for key in [
        row_prefix(invalid),
        gsi_index_prefix(invalid, INDEX_ID),
        vec_list_extent_key(invalid, INDEX_ID, DOC_ID),
        payload_doc_key(invalid, DOC_ID),
    ] {
        assert!(matches!(key, Err(Error::InvalidArgument(_))));
    }
}
