use super::*;

#[test]
fn redacts_all_secret_and_pii_categories() {
    let input = concat!(
        "auth=Bearer tok_abc123_xyz\n",
        "openai=sk-proj-1234567890abcdef\n",
        "openrouter=sk-or-v1-abcdef1234567890\n",
        "github=ghp_1234567890abcdefghij\n",
        "aws=AKIAIOSFODNN7EXAMPLE\n",
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----\n",
        "password=MySecretPass99 secret=\"topsecretval\" token=tok999\n",
        "db=https://dbadmin:hunter2@db.internal:5432/gamja\n",
        "jwt=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyMSJ9.sig123\n",
        "contact=alice.ops@example.com ssn=123-45-6789 cc=4111-1111-1111-1111"
    );
    let outcome = scrub_outbound(input);
    for leaked in [
        "tok_abc123_xyz",
        "sk-proj-1234567890abcdef",
        "sk-or-v1-abcdef1234567890",
        "ghp_1234567890abcdefghij",
        "AKIAIOSFODNN7EXAMPLE",
        "MIIEowIBAAKCAQEAtest",
        "MySecretPass99",
        "topsecretval",
        "tok999",
        "dbadmin:hunter2",
        "eyJhbGciOiJIUzI1NiJ9",
        "alice.ops@example.com",
        "123-45-6789",
        "4111-1111-1111-1111",
    ] {
        assert!(
            !outcome.sanitized.contains(leaked),
            "leaked {leaked} in {}",
            outcome.sanitized
        );
    }
    assert!(outcome.report.had_redactions());
    assert!(
        outcome
            .sanitized
            .contains("https://[REDACTED:URL_USERINFO]@db.internal:5432/gamja")
    );
}
