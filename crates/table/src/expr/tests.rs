use super::*;
use crate::keys;
use contracts::table::{
    AttributeType, AttributeValue, ConditionExpr, FilterExpr, Item, KeyAttribute, KeyScalar,
    KeySchema, ReturnValues, TableId, TableKey, UpdateExpr, cmp_number_str,
};
use std::{cmp::Ordering, collections::BTreeMap};

fn sample_schema() -> KeySchema {
    KeySchema {
        partition_key: KeyAttribute {
            name: "pk".to_owned(),
            kind: AttributeType::String,
        },
        sort_key: Some(KeyAttribute {
            name: "sk".to_owned(),
            kind: AttributeType::Number,
        }),
    }
}

fn sample_item() -> Item {
    let mut nested = BTreeMap::new();
    nested.insert("score".to_owned(), AttributeValue::N("42.5".to_owned()));
    nested.insert("active".to_owned(), AttributeValue::Bool(true));

    let mut meta = BTreeMap::new();
    meta.insert(
        "items".to_owned(),
        AttributeValue::L(vec![
            AttributeValue::M(nested),
            AttributeValue::S("second".to_owned()),
            AttributeValue::S("third".to_owned()),
        ]),
    );
    meta.insert(
        "note".to_owned(),
        AttributeValue::S("hello world".to_owned()),
    );

    let mut item = Item::new();
    item.insert("pk".to_owned(), AttributeValue::S("user#1".to_owned()));
    item.insert("sk".to_owned(), AttributeValue::N("100".to_owned()));
    item.insert(
        "status".to_owned(),
        AttributeValue::S("active_v2".to_owned()),
    );
    item.insert("count".to_owned(), AttributeValue::N("10".to_owned()));
    item.insert(
        "tags".to_owned(),
        AttributeValue::Ss(vec!["rust".to_owned(), "storage".to_owned()]),
    );
    item.insert(
        "nums".to_owned(),
        AttributeValue::Ns(vec!["1".to_owned(), "2.5".to_owned()]),
    );
    item.insert("raw".to_owned(), AttributeValue::B(vec![1, 2, 3, 4]));
    item.insert("nil".to_owned(), AttributeValue::Null);
    item.insert("vec".to_owned(), AttributeValue::V(vec![0.5, -0.25, 1.0]));
    item.insert("meta".to_owned(), AttributeValue::M(meta));
    item
}

#[test]
fn composite_keys_preserve_order_and_never_collide_on_prefixes() {
    let tid = TableId(7);

    // Variable-length string keys containing embedded NULs and prefix overlaps.
    let pks = ["a", "a\0", "a\0b", "ab", "b"];
    let sks = ["-100", "-2.5", "0", "1", "9.5", "10", "100.25"];

    let mut encoded_rows = Vec::new();
    for pk in &pks {
        for sk in &sks {
            let tk = TableKey {
                pk: KeyScalar::String((*pk).to_owned()),
                sk: Some(KeyScalar::Number((*sk).to_owned())),
            };
            let k = keys::row_key(tid, &tk).unwrap();
            let decoded = keys::decode_row_key(tid, &k).unwrap();
            assert_eq!(decoded.pk, tk.pk);
            assert_eq!(
                decoded
                    .sk
                    .as_ref()
                    .unwrap()
                    .cmp_canonical(tk.sk.as_ref().unwrap())
                    .unwrap(),
                Ordering::Equal
            );
            encoded_rows.push((pk, sk, k));
        }
    }
    for pair in encoded_rows.windows(2) {
        assert!(
            pair[0].2 < pair[1].2,
            "order broken between {:?} and {:?}",
            pair[0],
            pair[1]
        );
    }

    // Prefix isolation: row_pk_prefix("a") only matches "a", never "a\0" or "ab".
    let pfx_a = keys::row_pk_prefix(tid, &KeyScalar::String("a".to_owned())).unwrap();
    let end_a = keys::prefix_end(&pfx_a).unwrap();
    let matched: Vec<_> = encoded_rows
        .iter()
        .filter(|(_, _, k)| k.as_slice() >= pfx_a.as_slice() && k.as_slice() < end_a.as_slice())
        .map(|(pk, _, _)| *pk)
        .collect();
    assert_eq!(matched.len(), sks.len());
    assert!(matched.iter().all(|&&pk| pk == "a"));
}

#[test]
fn lsi_vec_ttl_and_cdc_keys_roundtrip_and_order() {
    let tid = TableId(42);
    let lsi_id = keys::deterministic_index_id("by-score");
    let pk = KeyScalar::String("p1".to_owned());

    let k1 = keys::lsi_key(
        tid,
        lsi_id,
        &pk,
        &KeyScalar::Number("-5".to_owned()),
        &KeyScalar::String("b".to_owned()),
    )
    .unwrap();
    let k2 = keys::lsi_key(
        tid,
        lsi_id,
        &pk,
        &KeyScalar::Number("10".to_owned()),
        &KeyScalar::String("a".to_owned()),
    )
    .unwrap();
    assert!(k1 < k2);
    let (d_pk, d_lsi_sk, d_base_sk) = keys::decode_lsi_key(tid, lsi_id, &k1).unwrap();
    assert_eq!(d_pk, pk);
    assert_eq!(d_lsi_sk, KeyScalar::Number("-5".to_owned()));
    assert_eq!(d_base_sk, KeyScalar::String("b".to_owned()));

    let tk = TableKey {
        pk: KeyScalar::Binary(vec![0, 1, 0, 2]),
        sk: Some(KeyScalar::String("s".to_owned())),
    };
    let vd = keys::vec_delta_key(tid, 3, &tk).unwrap();
    assert_eq!(keys::decode_vec_delta_key(tid, 3, &vd).unwrap(), tk);

    let ttl1 = keys::ttl_key(tid, 1000, &tk).unwrap();
    let ttl2 = keys::ttl_key(tid, 1001, &tk).unwrap();
    let upper = keys::ttl_upper_bound(tid, 1000).unwrap();
    assert!(ttl1 < upper && ttl2 >= upper);
    assert_eq!(
        keys::decode_ttl_key(tid, &ttl1).unwrap(),
        (1000, tk.clone())
    );

    let cdc1 = keys::cdc_key(tid, 9).unwrap();
    let cdc2 = keys::cdc_key(tid, 10).unwrap();
    assert!(cdc1 < cdc2);
    assert_eq!(keys::decode_cdc_key(tid, &cdc2).unwrap(), 10);

    // Table prefix boundaries do not overlap across table IDs or sections.
    assert!(keys::meta_prefix(TableId(1)).unwrap() != keys::meta_prefix(TableId(2)).unwrap());
    assert!(
        keys::vec_list_extent_key(tid, 1, 0).unwrap()
            < keys::vec_list_extent_key(tid, 1, 99).unwrap()
    );
    assert!(
        keys::vec_raw_extent_key(tid, 1, 0).unwrap()
            < keys::vec_raw_extent_key(tid, 1, 99).unwrap()
    );
    let map_k = keys::spfresh_map_key(tid, 1, &tk.encode_composite_key().unwrap()).unwrap();
    assert_eq!(keys::decode_spfresh_map_key(tid, 1, &map_k).unwrap(), tk);

    // Scalar prefix for begins_with on String and Binary.
    let s_pfx = keys::encode_scalar_prefix(&KeyScalar::String("pre\0".to_owned())).unwrap();
    let s_full = KeyScalar::String("pre\0fix".to_owned())
        .encode_order_key()
        .unwrap();
    let s_other = KeyScalar::String("preX".to_owned())
        .encode_order_key()
        .unwrap();
    assert!(s_full.starts_with(&s_pfx));
    assert!(!s_other.starts_with(&s_pfx));
}

#[test]
fn condition_and_filter_comparators_functions_and_boolean_precedence() {
    let item = sample_item();
    let mut names = BTreeMap::new();
    names.insert("#st".to_owned(), "status".to_owned());
    names.insert("#m".to_owned(), "meta".to_owned());

    let mut values = BTreeMap::new();
    values.insert(":pfx".to_owned(), AttributeValue::S("active".to_owned()));
    values.insert(":lo".to_owned(), AttributeValue::N("40".to_owned()));
    values.insert(":hi".to_owned(), AttributeValue::N("50".to_owned()));
    values.insert(":tag".to_owned(), AttributeValue::S("rust".to_owned()));
    values.insert(":t_str".to_owned(), AttributeValue::S("S".to_owned()));
    values.insert(":t_vec".to_owned(), AttributeValue::S("V".to_owned()));
    values.insert(":ten".to_owned(), AttributeValue::N("10.00".to_owned()));
    values.insert(":two".to_owned(), AttributeValue::N("2".to_owned()));
    values.insert(":five".to_owned(), AttributeValue::N("5".to_owned()));
    values.insert(":raw_pfx".to_owned(), AttributeValue::B(vec![1, 2]));
    values.insert(":num_in".to_owned(), AttributeValue::N("2.50".to_owned()));
    values.insert(
        ":missing_val".to_owned(),
        AttributeValue::S("nope".to_owned()),
    );

    let cond = ConditionExpr {
        expression: "(begins_with(#st, :pfx) AND #m.items[0].score BETWEEN :lo AND :hi) \
            AND attribute_exists(nil) AND attribute_not_exists(ghost) \
            AND attribute_type(#st, :t_str) AND attribute_type(vec, :t_vec) \
            AND contains(tags, :tag) AND contains(nums, :num_in) \
            AND begins_with(raw, :raw_pfx) \
            AND size(tags) = :two AND size(meta.note) > :five \
            AND count = :ten AND sk IN (:lo, :ten, :hi) OR ghost = :missing_val"
            .to_owned(),
        expr_attr_names: names.clone(),
        expr_attr_values: values.clone(),
    };
    let mut values_with_100 = values.clone();
    values_with_100.insert(":hi".to_owned(), AttributeValue::N("100".to_owned()));
    let cond = ConditionExpr {
        expr_attr_values: values_with_100.clone(),
        ..cond
    };
    let compiled = CompiledCondition::compile(&cond).unwrap();
    assert!(compiled.eval(&item).unwrap());

    // Missing attribute with `<>` must evaluate to false in DynamoDB, while `NOT (missing = :v)` is true.
    let missing_ne = FilterExpr {
        expression: "ghost <> :pfx".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: values.clone(),
    };
    assert!(
        !CompiledFilter::compile(&missing_ne)
            .unwrap()
            .eval(&item)
            .unwrap()
    );

    let not_missing_eq = FilterExpr {
        expression: "NOT (ghost = :pfx)".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: values,
    };
    assert!(
        CompiledFilter::compile(&not_missing_eq)
            .unwrap()
            .eval(&item)
            .unwrap()
    );
}

#[test]
fn key_condition_extraction_and_validation() {
    let schema = sample_schema();
    let mut values = BTreeMap::new();
    values.insert(":pk".to_owned(), AttributeValue::S("user#1".to_owned()));
    values.insert(":lo".to_owned(), AttributeValue::N("10".to_owned()));
    values.insert(":hi".to_owned(), AttributeValue::N("200".to_owned()));

    let kc = KeyCondition {
        expression: "pk = :pk AND sk BETWEEN :lo AND :hi".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: values.clone(),
    };
    let parsed = CompiledKeyCondition::compile(&kc, &schema).unwrap();
    assert_eq!(parsed.pk, KeyScalar::String("user#1".to_owned()));
    assert_eq!(
        parsed.sk,
        Some(SortKeyCondition::Between {
            low: KeyScalar::Number("10".to_owned()),
            high: KeyScalar::Number("200".to_owned()),
        })
    );

    // Reversed BETWEEN bounds must fail.
    let bad_between = KeyCondition {
        expression: "pk = :pk AND sk BETWEEN :hi AND :lo".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: values.clone(),
    };
    assert!(CompiledKeyCondition::compile(&bad_between, &schema).is_err());

    // begins_with on Number sort key must fail.
    let bad_begins = KeyCondition {
        expression: "pk = :pk AND begins_with(sk, :lo)".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: values.clone(),
    };
    assert!(CompiledKeyCondition::compile(&bad_begins, &schema).is_err());

    // OR in KeyCondition must fail.
    let bad_or = KeyCondition {
        expression: "pk = :pk OR sk = :lo".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: values,
    };
    assert!(CompiledKeyCondition::compile(&bad_or, &schema).is_err());
}

#[test]
fn projection_preserves_nested_maps_and_sparse_list_elements() {
    let item = sample_item();
    let mut names = BTreeMap::new();
    names.insert("#m".to_owned(), "meta".to_owned());
    let proj = CompiledProjection::compile(
        "pk, #m.items[2], #m.items[0].score, #m.items[0].active, nonexistent",
        &names,
    )
    .unwrap();
    let out = proj.apply(&item).unwrap();
    assert_eq!(out.get("pk"), Some(&AttributeValue::S("user#1".to_owned())));
    assert!(!out.contains_key("nonexistent"));
    let Some(AttributeValue::M(meta)) = out.get("meta") else {
        panic!("expected projected meta map");
    };
    let Some(AttributeValue::L(items)) = meta.get("items") else {
        panic!("expected projected items list");
    };
    assert_eq!(items.len(), 2);
    assert!(matches!(&items[0], AttributeValue::M(m) if m.len() == 2));
    assert_eq!(items[1], AttributeValue::S("third".to_owned()));
}

#[test]
fn update_set_remove_add_delete_decimal_math_and_return_values() {
    let schema = sample_schema();
    let key = TableKey {
        pk: KeyScalar::String("user#1".to_owned()),
        sk: Some(KeyScalar::Number("100".to_owned())),
    };
    let item = sample_item();

    let mut names = BTreeMap::new();
    names.insert("#st".to_owned(), "status".to_owned());
    let mut values = BTreeMap::new();
    values.insert(":inc".to_owned(), AttributeValue::N("0.2".to_owned()));
    values.insert(":base".to_owned(), AttributeValue::N("0.1".to_owned()));
    values.insert(
        ":extra".to_owned(),
        AttributeValue::L(vec![AttributeValue::S("fourth".to_owned())]),
    );
    values.insert(
        ":add_tags".to_owned(),
        AttributeValue::Ss(vec!["rust".to_owned(), "nvme".to_owned()]),
    );
    values.insert(
        ":del_nums".to_owned(),
        AttributeValue::Ns(vec!["1.0".to_owned(), "2.50".to_owned()]),
    );
    values.insert(":new_st".to_owned(), AttributeValue::S("ready".to_owned()));

    let upd = UpdateExpr {
        expression: "SET #st = :new_st, dec_sum = if_not_exists(missing_dec, :base) + :inc, \
            meta.items = list_append(meta.items, :extra) \
            REMOVE nil \
            ADD count :inc, tags :add_tags \
            DELETE nums :del_nums"
            .to_owned(),
        expr_attr_names: names.clone(),
        expr_attr_values: values.clone(),
    };
    let compiled = CompiledUpdate::compile(&upd).unwrap();
    let (updated, ret_updated_new) = compiled
        .apply(Some(&item), &key, &schema, ReturnValues::UpdatedNew)
        .unwrap();

    // Exact decimal math: 0.1 + 0.2 == 0.3 (not 0.30000000000000004).
    assert_eq!(
        updated.get("dec_sum"),
        Some(&AttributeValue::N("0.3".to_owned()))
    );
    assert_eq!(
        updated.get("count"),
        Some(&AttributeValue::N("10.2".to_owned()))
    );
    assert_eq!(
        updated.get("status"),
        Some(&AttributeValue::S("ready".to_owned()))
    );
    assert!(!updated.contains_key("nil"));
    // Deleting all elements of `nums` removes the empty set attribute completely.
    assert!(!updated.contains_key("nums"));
    assert_eq!(
        updated.get("tags"),
        Some(&AttributeValue::Ss(vec![
            "rust".to_owned(),
            "storage".to_owned(),
            "nvme".to_owned()
        ]))
    );
    let ret = ret_updated_new.unwrap();
    assert_eq!(
        ret.get("status"),
        Some(&AttributeValue::S("ready".to_owned()))
    );
    assert_eq!(
        ret.get("dec_sum"),
        Some(&AttributeValue::N("0.3".to_owned()))
    );

    // Upsert from None using if_not_exists + arithmetic.
    let upsert = UpdateExpr {
        expression: "SET hits = if_not_exists(hits, :base) + :inc".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: values.clone(),
    };
    let (created, ret_old) = CompiledUpdate::compile(&upsert)
        .unwrap()
        .apply(None, &key, &schema, ReturnValues::UpdatedOld)
        .unwrap();
    assert!(ret_old.is_none());
    assert_eq!(
        created.get("pk"),
        Some(&AttributeValue::S("user#1".to_owned()))
    );
    assert_eq!(
        created.get("hits"),
        Some(&AttributeValue::N("0.3".to_owned()))
    );

    // Overlapping update paths must be rejected.
    let overlap = UpdateExpr {
        expression: "SET meta.note = :new_st REMOVE meta".to_owned(),
        expr_attr_names: names,
        expr_attr_values: values.clone(),
    };
    assert!(CompiledUpdate::compile(&overlap).is_err());

    // Mutating primary key attributes must be rejected.
    let pk_mut = UpdateExpr {
        expression: "SET pk = :new_st".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: values,
    };
    assert!(
        CompiledUpdate::compile(&pk_mut)
            .unwrap()
            .apply(Some(&item), &key, &schema, ReturnValues::None)
            .is_err()
    );

    // Exact decimal subtraction checks.
    assert_eq!(
        cmp_number_str(
            &update::decimal_add("100.00", "99.95", true).unwrap(),
            "0.05"
        )
        .unwrap(),
        Ordering::Equal
    );
    assert_eq!(update::decimal_add("42.5", "42.5", true).unwrap(), "0");
}
