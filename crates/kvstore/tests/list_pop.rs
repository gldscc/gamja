mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{InMemoryTablePort, MockClock, exec};
use contracts::table::{MAX_TRANSACT_WRITE_ITEMS, PutItemReq, ReturnValues, TableId, TablePort};
use kvstore::engine::schema;
use kvstore::{KvEngine, RespValue, SessionState};

const TABLE: TableId = TableId(99);

fn list(
    values: &[&str],
) -> (
    Arc<KvEngine>,
    Arc<InMemoryTablePort>,
    Arc<MockClock>,
    SessionState,
    String,
) {
    let table = Arc::new(InMemoryTablePort::new());
    let clock = Arc::new(MockClock::new(1000));
    let engine = Arc::new(KvEngine::new(TABLE, table.clone(), clock.clone(), None));
    let mut session = SessionState::new(1, "ns", "cl", false);
    let Ok(pk) = schema::data_pk(&session.keyspace(), b"list") else {
        panic!("invalid test list key")
    };
    let mut push = vec!["RPUSH", "list"];
    push.extend_from_slice(values);
    assert_eq!(
        exec(&engine, &mut session, &push),
        RespValue::integer(values.len() as i64)
    );
    (engine, table, clock, session, pk)
}

#[test]
fn missing_middle_slot_preserves_root_and_every_surviving_row() {
    for count in [3, MAX_TRANSACT_WRITE_ITEMS + 1] {
        let (engine, table, _, mut session, pk) = list(&vec!["value"; count]);
        let root = schema::parse_meta(&table.get_raw_row(&pk, schema::META_SK).unwrap()).unwrap();
        let middle = schema::list_sk(root.version, root.head + (count / 2) as i64);
        assert!(table.delete_raw_row(&pk, &middle));
        let before = table.rows_for_pk(&pk);
        let writes = table.transact_write_calls.load(Ordering::SeqCst);
        for command in ["LPOP", "RPOP"] {
            assert_eq!(
                exec(&engine, &mut session, &[command, "list", "0"]),
                RespValue::Array(vec![])
            );
            assert_eq!(
                exec(
                    &engine,
                    &mut session,
                    &[command, "list", &count.to_string()]
                ),
                RespValue::error("ERR corrupt list element")
            );
            assert_eq!(table.rows_for_pk(&pk), before);
            assert_eq!(table.transact_write_calls.load(Ordering::SeqCst), writes);
        }
    }
}

#[test]
fn missing_binary_value_cannot_turn_a_single_pop_into_null() {
    let (engine, table, _, mut session, pk) = list(&["a"]);
    let root = schema::parse_meta(&table.get_raw_row(&pk, schema::META_SK).unwrap()).unwrap();
    let mut item = table
        .get_raw_row(&pk, &schema::list_sk(root.version, root.head))
        .unwrap();
    item.remove(schema::ATTR_VAL);
    table
        .put_item(&PutItemReq {
            table_id: TABLE,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    let before = table.rows_for_pk(&pk);
    assert_eq!(
        exec(&engine, &mut session, &["RPOP", "list"]),
        RespValue::error("ERR corrupt list element")
    );
    assert_eq!(table.rows_for_pk(&pk), before);
}

#[test]
fn concurrent_pop_retries_from_the_new_root() {
    let (engine, table, _, mut session, pk) = list(&["a", "b", "c"]);
    let other = engine.clone();
    *table.before_batch_get_hook.lock() = Some(Box::new(move || {
        let mut second = SessionState::new(2, "ns", "cl", false);
        assert_eq!(
            exec(&other, &mut second, &["RPOP", "list"]),
            RespValue::bulk("c")
        );
    }));
    assert_eq!(
        exec(&engine, &mut session, &["RPOP", "list", "3"]),
        RespValue::Array(vec![RespValue::bulk("b"), RespValue::bulk("a")])
    );
    assert_eq!(
        exec(&engine, &mut session, &["LPOP", "list"]),
        RespValue::Null
    );
    assert!(table.rows_for_pk(&pk).is_empty());
}

#[test]
fn root_expiry_during_a_short_read_returns_null() {
    let (engine, table, clock, mut session, pk) = list(&["a"]);
    assert_eq!(
        exec(&engine, &mut session, &["EXPIRE", "list", "1"]),
        RespValue::integer(1)
    );
    let root = schema::parse_meta(&table.get_raw_row(&pk, schema::META_SK).unwrap()).unwrap();
    assert!(table.delete_raw_row(&pk, &schema::list_sk(root.version, root.head)));
    *table.before_batch_get_hook.lock() = Some(Box::new(move || clock.advance_ms(1000)));
    assert_eq!(
        exec(&engine, &mut session, &["LPOP", "list"]),
        RespValue::Null
    );
}
