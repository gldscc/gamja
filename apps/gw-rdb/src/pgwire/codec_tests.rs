use super::super::codec::{
    DEFAULT_MAX_PG_FRAME_BYTES, DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES, MAX_PG_FRAME_BYTES_CEILING,
    MIN_PG_FRAME_BYTES,
};
use super::*;
use tokio::io::AsyncWriteExt;

fn encode_query_frame(sql: &str) -> Vec<u8> {
    let len = (4 + sql.len() + 1) as i32;
    let mut frame = Vec::with_capacity(1 + len as usize);
    frame.push(b'Q');
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(sql.as_bytes());
    frame.push(0);
    frame
}

fn encode_copy_data_frame(payload: &[u8]) -> Vec<u8> {
    let len = (4 + payload.len()) as i32;
    let mut frame = Vec::with_capacity(1 + len as usize);
    frame.push(b'd');
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

#[test]
fn clamp_max_pg_frame_bytes_enforces_bounds() {
    assert_eq!(clamp_max_pg_frame_bytes(0), MIN_PG_FRAME_BYTES);
    assert_eq!(clamp_max_pg_frame_bytes(1024), MIN_PG_FRAME_BYTES);
    assert_eq!(
        clamp_max_pg_frame_bytes(DEFAULT_MAX_PG_FRAME_BYTES),
        DEFAULT_MAX_PG_FRAME_BYTES
    );
    assert_eq!(
        clamp_max_pg_frame_bytes(32 * 1024 * 1024),
        MAX_PG_FRAME_BYTES_CEILING
    );
}

#[tokio::test]
async fn pg_frame_reader_rejects_oversized_frame_with_sqlstate_53200() {
    let budget = Arc::new(BodyByteBudget::new(DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES));
    let mut reader = PgFrameReader::new(
        MIN_PG_FRAME_BYTES,
        DEFAULT_PG_FRAME_READ_TIMEOUT,
        Arc::clone(&budget),
    );
    assert_eq!(reader.max_frame_bytes(), MIN_PG_FRAME_BYTES);

    let oversized_len = (MIN_PG_FRAME_BYTES + 1) as i32;
    let mut raw = Vec::new();
    raw.push(b'Q');
    raw.extend_from_slice(&oversized_len.to_be_bytes());
    let mut cursor = std::io::Cursor::new(raw);

    let err = reader.read_message(&mut cursor).await.unwrap_err();
    assert_eq!(err.code, RdbErrorCode::OutOfMemory);
    assert_eq!(err.sqlstate(), "53200");
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test]
async fn pg_frame_reader_enforces_shared_budget_for_in_flight_and_owned_frames() {
    // Budget allows one 128 KiB frame at a time, not two concurrently.
    let budget = Arc::new(BodyByteBudget::new(160 * 1024));
    let mut reader_a = PgFrameReader::new(
        DEFAULT_MAX_PG_FRAME_BYTES,
        DEFAULT_PG_FRAME_READ_TIMEOUT,
        Arc::clone(&budget),
    );
    let mut reader_b = PgFrameReader::new(
        DEFAULT_MAX_PG_FRAME_BYTES,
        DEFAULT_PG_FRAME_READ_TIMEOUT,
        Arc::clone(&budget),
    );

    let payload_len = 128 * 1024;
    let copy_a = vec![b'a'; payload_len];
    let frame_a = encode_copy_data_frame(&copy_a);

    // Stream A sends only the header first so reader_a holds its 128 KiB budget lease
    // while awaiting the body bytes.
    let (mut writer_a, mut stream_a) = tokio::io::duplex(256 * 1024);
    writer_a.write_all(&frame_a[..5]).await.unwrap();

    let task_a = tokio::spawn(async move {
        let frame = reader_a.read_message(&mut stream_a).await?;
        Ok::<_, RdbError>((frame, reader_a.buf.capacity()))
    });

    for _ in 0..50 {
        if budget.in_use() >= payload_len {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(budget.in_use() >= payload_len);

    // Concurrent reader_b requesting another 128 KiB frame must fail closed with 53200.
    let frame_b = encode_copy_data_frame(&vec![b'b'; payload_len]);
    let mut cursor_b = std::io::Cursor::new(frame_b.clone());
    let err = reader_b.read_message(&mut cursor_b).await.unwrap_err();
    assert_eq!(err.code, RdbErrorCode::OutOfMemory);
    assert_eq!(err.sqlstate(), "53200");

    // Complete stream A; the returned owned CopyData frame MUST keep the shared budget
    // charged for as long as the caller holds it!
    writer_a.write_all(&frame_a[5..]).await.unwrap();
    let (owned_a, cap_a) = task_a.await.unwrap().unwrap();
    let owned_a = owned_a.expect("CopyData frame");
    assert_eq!(cap_a, 0);
    assert!(owned_a.leased_bytes() >= payload_len);
    assert_eq!(budget.in_use(), owned_a.leased_bytes());
    assert_eq!(owned_a.message, FrontendMessage::CopyData(copy_a));

    // While caller still holds `owned_a`, reader_b must STILL be rejected with 53200.
    let mut cursor_b_while_held = std::io::Cursor::new(frame_b.clone());
    let err = reader_b
        .read_message(&mut cursor_b_while_held)
        .await
        .unwrap_err();
    assert_eq!(err.code, RdbErrorCode::OutOfMemory);
    assert_eq!(err.sqlstate(), "53200");

    // Dropping the owned frame releases the shared budget so reader_b succeeds.
    drop(owned_a);
    assert_eq!(budget.in_use(), 0);

    let mut cursor_b_retry = std::io::Cursor::new(frame_b);
    let owned_b = reader_b
        .read_message(&mut cursor_b_retry)
        .await
        .unwrap()
        .expect("CopyData frame");
    assert!(matches!(owned_b.message, FrontendMessage::CopyData(_)));
    assert!(budget.in_use() >= payload_len);
    drop(owned_b);
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test]
async fn pg_frame_reader_charges_retained_buffer_capacity_and_reuses_without_double_charge() {
    let budget = Arc::new(BodyByteBudget::new(104 * 1024));
    let mut reader_a = PgFrameReader::new(
        DEFAULT_MAX_PG_FRAME_BYTES,
        DEFAULT_PG_FRAME_READ_TIMEOUT,
        Arc::clone(&budget),
    );
    let mut reader_b = PgFrameReader::new(
        DEFAULT_MAX_PG_FRAME_BYTES,
        DEFAULT_PG_FRAME_READ_TIMEOUT,
        Arc::clone(&budget),
    );

    // Large frame (> PG_FRAME_IDLE_RETAIN_BYTES) transfers zero-copy and leaves 0 retained.
    let large_sql = "x".repeat(80 * 1024);
    let mut large_cursor = std::io::Cursor::new(encode_query_frame(&large_sql));
    let large_frame = reader_a
        .read_message(&mut large_cursor)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reader_a.buf.capacity(), 0);
    assert_eq!(large_frame.message, FrontendMessage::Query(large_sql));
    drop(large_frame);
    assert_eq!(budget.in_use(), 0);

    // Small frame (<= PG_FRAME_IDLE_RETAIN_BYTES) retains scratch capacity AND charges it.
    let medium_sql = "m".repeat(48 * 1024);
    let mut med_cursor = std::io::Cursor::new(encode_query_frame(&medium_sql));
    let med_frame = reader_a
        .read_message(&mut med_cursor)
        .await
        .unwrap()
        .unwrap();
    let retained_cap = reader_a.buf.capacity();
    assert!((48 * 1024..=PG_FRAME_IDLE_RETAIN_BYTES).contains(&retained_cap));
    assert_eq!(budget.in_use(), retained_cap + med_frame.leased_bytes());
    drop(med_frame);
    assert_eq!(budget.in_use(), retained_cap);

    // Reusing reader_a's retained buffer for a smaller query does not grow the retained charge.
    let small_sql = "SELECT 1";
    let mut small_cursor = std::io::Cursor::new(encode_query_frame(small_sql));
    let small_frame = reader_a
        .read_message(&mut small_cursor)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reader_a.buf.capacity(), retained_cap);
    assert_eq!(
        small_frame.message,
        FrontendMessage::Query(small_sql.into())
    );
    drop(small_frame);
    assert_eq!(budget.in_use(), retained_cap);

    // Because reader_a's retained capacity is charged, reader_b cannot exceed the remaining budget.
    let mut b_cursor = std::io::Cursor::new(encode_copy_data_frame(&vec![b'z'; 60 * 1024]));
    let err = reader_b.read_message(&mut b_cursor).await.unwrap_err();
    assert_eq!(err.code, RdbErrorCode::OutOfMemory);
    assert_eq!(err.sqlstate(), "53200");

    // Dropping reader_a releases its retained scratch buffer and frees the budget for reader_b.
    drop(reader_a);
    assert_eq!(budget.in_use(), 0);
    let mut b_retry = std::io::Cursor::new(encode_copy_data_frame(&vec![b'z'; 60 * 1024]));
    let b_frame = reader_b.read_message(&mut b_retry).await.unwrap().unwrap();
    drop(b_frame);
    drop(reader_b);
    assert_eq!(budget.in_use(), 0);
}

#[tokio::test]
async fn pg_frame_reader_times_out_stalled_upload_while_idle_connection_stays_usable() {
    let budget = Arc::new(BodyByteBudget::new(160 * 1024));
    let timeout = Duration::from_millis(60);
    let mut stalled_reader =
        PgFrameReader::new(DEFAULT_MAX_PG_FRAME_BYTES, timeout, Arc::clone(&budget));
    let mut idle_reader =
        PgFrameReader::new(DEFAULT_MAX_PG_FRAME_BYTES, timeout, Arc::clone(&budget));

    let payload_len = 128 * 1024;
    let stalled_frame = encode_copy_data_frame(&vec![b's'; payload_len]);
    let (mut stalled_writer, mut stalled_stream) = tokio::io::duplex(256 * 1024);
    let (mut idle_writer, mut idle_stream) = tokio::io::duplex(64 * 1024);

    // Stalled connection sends header only, holding the shared 128 KiB reservation.
    stalled_writer.write_all(&stalled_frame[..5]).await.unwrap();
    let stalled_task =
        tokio::spawn(async move { stalled_reader.read_message(&mut stalled_stream).await });

    // Idle connection is already waiting for its next frame (no bytes sent yet).
    let idle_task = tokio::spawn(async move {
        let frame = idle_reader.read_message(&mut idle_stream).await?;
        Ok::<_, RdbError>(frame)
    });

    // Wait for stalled_reader to time out and release its memory + shared lease.
    let err = stalled_task.await.unwrap().unwrap_err();
    assert!(
        err.message.contains("timed out"),
        "expected timeout error, got: {}",
        err.message
    );
    assert_eq!(budget.in_use(), 0);

    // Idle connection waited longer than `frame_read_timeout` without sending a byte,
    // yet must still accept and parse a full query cleanly.
    tokio::time::sleep(Duration::from_millis(30)).await;
    let ok_query = encode_query_frame("SELECT 42");
    idle_writer.write_all(&ok_query).await.unwrap();
    let frame = idle_task.await.unwrap().unwrap().expect("idle query frame");
    assert_eq!(frame.message, FrontendMessage::Query("SELECT 42".into()));
    drop(frame);
    assert_eq!(budget.in_use(), 0);
}
