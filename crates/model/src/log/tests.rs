use super::*;
use crate::time::parse_rfc3339_utc;

const SAMPLE_TS_MS: u64 = 1_709_164_800_042; // 2024-02-29T00:00:00.042Z

#[test]
fn parse_format_and_level_handle_case_whitespace_and_invalid_values() {
    assert_eq!(LogFormat::parse("json"), Some(LogFormat::Json));
    assert_eq!(LogFormat::parse(" JSON "), Some(LogFormat::Json));
    assert_eq!(LogFormat::parse("text"), Some(LogFormat::Text));
    assert_eq!(LogFormat::parse("TeXt"), Some(LogFormat::Text));
    assert_eq!(LogFormat::parse("xml"), None);
    assert_eq!(LogFormat::parse(""), None);

    assert_eq!(LogLevel::parse("debug"), Some(LogLevel::Debug));
    assert_eq!(LogLevel::parse("INFO"), Some(LogLevel::Info));
    assert_eq!(LogLevel::parse("warn"), Some(LogLevel::Warn));
    assert_eq!(LogLevel::parse("WARNING"), Some(LogLevel::Warn));
    assert_eq!(LogLevel::parse(" error "), Some(LogLevel::Error));
    assert_eq!(LogLevel::parse("trace"), None);
}

#[test]
fn escape_json_str_escapes_quotes_backslashes_and_control_characters() {
    let mut out = String::new();
    escape_json_str("a\"b\\c\x08d\x0ce\nf\rg\th\x00\x1f감자", &mut out);
    assert_eq!(out, r#"a\"b\\c\bd\fe\nf\rg\th\u0000\u001f감자"#);
}

#[test]
fn format_timestamp_ms_produces_valid_rfc3339_utc() {
    let mut ts = String::new();
    format_timestamp_ms(SAMPLE_TS_MS, &mut ts);
    assert_eq!(ts, "2024-02-29T00:00:00.042Z");
    assert_eq!(parse_rfc3339_utc(&ts).unwrap(), 1_709_164_800);
}

#[test]
fn format_timestamp_ms_saturates_at_the_rfc3339_upper_bound() {
    let last_second = parse_rfc3339_utc("9999-12-31T23:59:59Z").unwrap();
    let last_ms = last_second * 1_000 + 999;

    for unix_ms in [last_ms, last_ms + 1, u64::MAX] {
        let mut ts = String::new();
        format_timestamp_ms(unix_ms, &mut ts);
        assert_eq!(ts, "9999-12-31T23:59:59.999Z", "unix_ms={unix_ms}");
        assert_eq!(parse_rfc3339_utc(&ts).unwrap(), last_second);
    }
}

#[test]
fn text_formatting_renders_readable_single_line_with_fields() {
    let opt: Option<&str> = Some("127.0.0.1:9090");
    let err = crate::Error::Conflict("leader stepped down\nretry".into());
    let line = format_record(
        LogFormat::Text,
        SAMPLE_TS_MS,
        LogLevel::Warn,
        "gamja-agent",
        "ready\nnext",
        &[
            Field::str("node_id", "node-1"),
            Field::str("empty", ""),
            Field::display("error", &err),
            Field::debug("metrics", &opt),
            Field::u64("epoch", 7),
            Field::i64("delta", -3),
            Field::u128("elapsed_us", 12_345),
            Field::usize("workers", 4),
            Field::bool("ok", true),
        ],
    );
    assert!(!line.contains('\n') && !line.contains('\r'));
    assert_eq!(
        line,
        "2024-02-29T00:00:00.042Z WARN gamja-agent ready\\nnext node_id=node-1 empty=\"\" error=\"conflict: leader stepped down\\nretry\" metrics=\"Some(\\\"127.0.0.1:9090\\\")\" epoch=7 delta=-3 elapsed_us=12345 workers=4 ok=true"
    );
}

#[test]
fn del_in_field_values_is_escaped_only_in_text() {
    let fields = [
        Field::str("value", "left\x7fright"),
        Field::display("display", &"\"\x7f\\\x08\x00"),
    ];
    let text = format_record(
        LogFormat::Text,
        SAMPLE_TS_MS,
        LogLevel::Info,
        "test",
        "",
        &fields,
    );
    assert_eq!(
        text,
        r#"2024-02-29T00:00:00.042Z INFO test value="left\x7fright" display="\"\x7f\\\b\u0000""#
    );

    let json = format_record(
        LogFormat::Json,
        SAMPLE_TS_MS,
        LogLevel::Info,
        "test",
        "",
        &fields,
    );
    assert_eq!(
        json,
        concat!(
            r#"{"timestamp":"2024-02-29T00:00:00.042Z","level":"info","component":"test","message":"","fields":{"value":"left"#,
            "\x7f",
            r#"right","display":"\""#,
            "\x7f",
            r#"\\\b\u0000"}}"#,
        )
    );
}

#[test]
fn json_formatting_renders_valid_jsonl_with_and_without_fields() {
    let plain = format_record(
        LogFormat::Json,
        SAMPLE_TS_MS,
        LogLevel::Info,
        "gamja-console",
        "listening on http://127.0.0.1:8080",
        &[],
    );
    assert_eq!(
        plain,
        r#"{"timestamp":"2024-02-29T00:00:00.042Z","level":"info","component":"gamja-console","message":"listening on http://127.0.0.1:8080"}"#
    );

    let err = crate::Error::InvalidArgument("bad \"key\"\nline2".into());
    let metrics: Option<&str> = Some("127.0.0.1:9090");
    let with_fields = format_record(
        LogFormat::Json,
        SAMPLE_TS_MS,
        LogLevel::Error,
        "gamja-controller",
        "failed\t\"op\"",
        &[
            Field::str("node", "n1"),
            Field::display("error", &err),
            Field::debug("metrics", &metrics),
            Field::u64("term", 9),
            Field::i64("skew_ms", -15),
            Field::u128("wait_us", 99),
            Field::usize("count", 2),
            Field::bool("fenced", false),
        ],
    );
    assert!(!with_fields.contains('\n') && !with_fields.contains('\r'));
    assert_eq!(
        with_fields,
        r#"{"timestamp":"2024-02-29T00:00:00.042Z","level":"error","component":"gamja-controller","message":"failed\t\"op\"","fields":{"node":"n1","error":"invalid argument: bad \"key\"\nline2","metrics":"Some(\"127.0.0.1:9090\")","term":9,"skew_ms":-15,"wait_us":99,"count":2,"fenced":false}}"#
    );
}

#[test]
fn log_to_filters_by_min_level_and_writes_single_terminated_line() {
    let mut buf = Vec::new();
    assert!(!log_to(
        &mut buf,
        LogFormat::Json,
        LogLevel::Warn,
        &LogEntry {
            timestamp_ms: SAMPLE_TS_MS,
            level: LogLevel::Debug,
            component: "test",
            message: "ignored debug",
            fields: &[],
        },
    ));
    assert!(!log_to(
        &mut buf,
        LogFormat::Json,
        LogLevel::Warn,
        &LogEntry {
            timestamp_ms: SAMPLE_TS_MS,
            level: LogLevel::Info,
            component: "test",
            message: "ignored info",
            fields: &[],
        },
    ));
    assert!(buf.is_empty());

    assert!(log_to(
        &mut buf,
        LogFormat::Json,
        LogLevel::Warn,
        &LogEntry {
            timestamp_ms: SAMPLE_TS_MS,
            level: LogLevel::Warn,
            component: "test",
            message: "emitted warn",
            fields: &[Field::u64("attempt", 1)],
        },
    ));
    assert!(log_to(
        &mut buf,
        LogFormat::Text,
        LogLevel::Warn,
        &LogEntry {
            timestamp_ms: SAMPLE_TS_MS,
            level: LogLevel::Error,
            component: "test",
            message: "emitted error",
            fields: &[Field::bool("fatal", true)],
        },
    ));

    let output = String::from_utf8(buf).unwrap();
    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(
        lines[0],
        r#"{"timestamp":"2024-02-29T00:00:00.042Z","level":"warn","component":"test","message":"emitted warn","fields":{"attempt":1}}"#
    );
    assert_eq!(
        lines[1],
        "2024-02-29T00:00:00.042Z ERROR test emitted error fatal=true"
    );
    assert!(output.ends_with('\n'));
}

#[test]
fn log_capture_records_filtered_events_and_cleans_up_on_drop() {
    let debug_capture = LogCapture::new(LogLevel::Debug);
    let warn_capture = LogCapture::new(LogLevel::Warn);

    debug(
        "capture-test",
        "debug-event",
        &[Field::str("marker", "dbg-1")],
    );
    warn(
        "capture-test",
        "warn-event",
        &[Field::str("marker", "wrn-1")],
    );

    let debug_out = debug_capture.snapshot();
    assert!(debug_out.contains("debug-event"));
    assert!(debug_out.contains("dbg-1"));
    assert!(debug_out.contains("warn-event"));
    assert!(debug_out.contains("wrn-1"));

    let warn_out = warn_capture.snapshot();
    assert!(!warn_out.contains("debug-event"));
    assert!(warn_out.contains("warn-event"));
    assert!(warn_out.contains("wrn-1"));

    drop(warn_capture);
    drop(debug_capture);
}

#[test]
fn with_request_id_injects_span_field_without_duplicating() {
    let mut buf = Vec::new();
    let req_id = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    assert_eq!(current_request_id(), None);
    with_request_id(req_id, || {
        assert_eq!(current_request_id().as_deref(), Some(req_id));
        assert!(log_to(
            &mut buf,
            LogFormat::Json,
            LogLevel::Info,
            &LogEntry {
                timestamp_ms: SAMPLE_TS_MS,
                level: LogLevel::Info,
                component: "gw",
                message: "handled",
                fields: &[Field::u64("status", 200)],
            },
        ));
        assert!(log_to(
            &mut buf,
            LogFormat::Text,
            LogLevel::Info,
            &LogEntry {
                timestamp_ms: SAMPLE_TS_MS,
                level: LogLevel::Info,
                component: "gw",
                message: "explicit",
                fields: &[Field::str("request_id", "EXPLICIT")],
            },
        ));
    });
    assert_eq!(current_request_id(), None);
    let output = String::from_utf8(buf).unwrap();
    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains(&format!("\"request_id\":\"{req_id}\"")));
    assert!(lines[1].contains("request_id=EXPLICIT"));
    assert!(!lines[1].contains(req_id));
}
