use super::{BufReader, read_smtp_reply};

#[tokio::test]
async fn code_only_terminates_without_consuming_the_next_reply() {
    for reply in ["250\r\n", "250-first\r\n250\r\n"] {
        let input = format!("{reply}550 rejected\r\n");
        let mut reader = BufReader::new(input.as_bytes());
        assert_eq!(read_smtp_reply(&mut reader, "250").await.unwrap(), reply);
        assert_eq!(
            read_smtp_reply(&mut reader, "550").await.unwrap(),
            "550 rejected\r\n"
        );
    }
}

#[tokio::test]
async fn multiline_preserves_capabilities_across_fragmented_reads() {
    let reply = "250-host\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n";
    let mut reader = BufReader::with_capacity(1, reply.as_bytes());
    assert_eq!(read_smtp_reply(&mut reader, "250").await.unwrap(), reply);
}

#[tokio::test]
async fn rejects_inconsistent_or_malformed_lines() {
    for reply in [
        "250-first\r\n550 rejected\r\n",
        "250-first\r\n550-other\r\n250 ok\r\n",
        "550-first\r\n250 ok\r\n",
        "250Xbad\r\n250 ok\r\n",
        "2500 bad\r\n250 ok\r\n",
        "250-first\r\n25\r\n",
        "250 ok\n",
        "250-first\n250 ok\r\n",
        "250 ok\rhidden\r\n",
    ] {
        let mut reader = BufReader::new(reply.as_bytes());
        assert!(
            read_smtp_reply(&mut reader, "250").await.is_err(),
            "{reply:?}"
        );
    }
}

#[tokio::test]
async fn eof_never_completes_a_reply() {
    for reply in [
        "",
        "250",
        "250 ok",
        "250 ok\r",
        "250-first\r\n",
        "250-first\r\n250 ok",
    ] {
        let mut reader = BufReader::new(reply.as_bytes());
        assert!(
            read_smtp_reply(&mut reader, "250").await.is_err(),
            "{reply:?}"
        );
    }
}
