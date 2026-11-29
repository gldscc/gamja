#![allow(clippy::unwrap_used)]
use auth::{Authority, Config, SamlConfig, ScimConfig};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use contracts::{StateCondition, StateMutation, StatePage, StateStore};
use model::{ChunkId, Error, Result};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Default)]
struct Memory(Mutex<BTreeMap<String, Vec<u8>>>);
impl StateStore for Memory {
    fn load(&self, key: &str) -> Result<Option<contracts::StateValue>> {
        Ok(self.0.lock().unwrap().get(key).cloned().map(Into::into))
    }
    fn save(&self, key: &str, value: &[u8]) -> Result<()> {
        self.0.lock().unwrap().insert(key.into(), value.into());
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let data = self.0.lock().unwrap();
        let mut keys: Vec<_> = data
            .keys()
            .filter(|key| key.starts_with(prefix) && after.is_none_or(|after| key.as_str() > after))
            .take(limit + 1)
            .cloned()
            .collect();
        let next = if keys.len() > limit {
            keys.pop();
            keys.last().cloned()
        } else {
            None
        };
        Ok(StatePage {
            keys,
            next_cursor: next,
        })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut data = self.0.lock().unwrap();
        for change in changes {
            let current = data.get(&change.key);
            if !match change.condition {
                StateCondition::Any => true,
                StateCondition::Missing => current.is_none(),
                StateCondition::Revision(revision) => {
                    current.is_some_and(|value| ChunkId::from_bytes(value) == revision)
                }
            } {
                return Err(Error::Conflict("CAS".into()));
            }
        }
        for change in changes {
            match &change.value {
                Some(value) => {
                    data.insert(change.key.clone(), value.clone());
                }
                None => {
                    data.remove(&change.key);
                }
            }
        }
        Ok(())
    }
}

struct StubCatalog(Vec<String>);
impl auth::user::Catalog for StubCatalog {
    fn buckets(&self) -> Vec<String> {
        self.0.clone()
    }
    fn list(&self, _b: &str, _p: &str, _a: Option<&str>, _l: usize) -> Result<auth::user::Page> {
        Ok(auth::user::Page {
            objects: Vec::new(),
            next_cursor: None,
        })
    }
}

struct StubFiles(Vec<auth::user::storage::Share>);
impl auth::user::storage::Storage for StubFiles {
    fn shares(&self) -> Vec<auth::user::storage::Share> {
        self.0.clone()
    }
    fn list(
        &self,
        _: &str,
        _: &str,
        _: Option<&str>,
        _: usize,
    ) -> Result<auth::user::storage::Directory> {
        Err(Error::NotFound)
    }
    fn stat(&self, _: &str, _: &str) -> Result<auth::user::storage::Node> {
        Err(Error::NotFound)
    }
    fn download(&self, _: &str, _: &str, _: &str, _: &mut dyn std::io::Write) -> Result<()> {
        Err(Error::NotFound)
    }
    fn upload(
        &self,
        _: &str,
        _: &str,
        _: &mut dyn std::io::Read,
    ) -> Result<auth::user::storage::Node> {
        Err(Error::NotFound)
    }
    fn replace(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &mut dyn std::io::Read,
        _: &str,
    ) -> Result<auth::user::storage::Node> {
        Err(Error::NotFound)
    }
    fn mkdir(&self, _: &str, _: &str) -> Result<()> {
        Err(Error::NotFound)
    }
    fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
        Err(Error::NotFound)
    }
    fn copy(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &std::sync::atomic::AtomicBool,
    ) -> Result<auth::user::storage::Node> {
        Err(Error::NotFound)
    }
    fn move_item(
        &self,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &str,
        _: &std::sync::atomic::AtomicBool,
    ) -> Result<auth::user::storage::MoveOutcome> {
        Err(Error::NotFound)
    }
}

struct NullConsole;
impl auth::http::console::ConsoleUi for NullConsole {
    fn asset(&self, _: &str) -> Option<auth::http::console::ConsoleAsset> {
        None
    }
    fn snapshot(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>>> + Send + '_>> {
        Box::pin(async { Ok(b"{}".to_vec()) })
    }
}

fn der_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = payload.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push(len as u8);
    }
    out.extend_from_slice(payload);
    out
}

fn build_p256_cert_pem(pub_key: &[u8]) -> String {
    let oid_ec = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);
    let oid_p256 = der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07]);
    let spki_alg = der_tlv(0x30, &[oid_ec, oid_p256].concat());
    let mut bit_payload = vec![0x00];
    bit_payload.extend_from_slice(pub_key);
    let spki = der_tlv(0x30, &[spki_alg, der_tlv(0x03, &bit_payload)].concat());

    let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02]));
    let serial = der_tlv(0x02, &[0x01]);
    let sig_alg = der_tlv(
        0x30,
        &der_tlv(0x06, &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]),
    );
    let cn = der_tlv(
        0x30,
        &der_tlv(
            0x31,
            &der_tlv(
                0x30,
                &[
                    der_tlv(0x06, &[0x55, 0x04, 0x03]),
                    der_tlv(0x0C, b"saml-idp"),
                ]
                .concat(),
            ),
        ),
    );
    let validity = der_tlv(
        0x30,
        &[
            der_tlv(0x17, b"250101000000Z"),
            der_tlv(0x17, b"350101000000Z"),
        ]
        .concat(),
    );
    let tbs = der_tlv(
        0x30,
        &[
            version,
            serial,
            sig_alg.clone(),
            cn.clone(),
            validity,
            cn,
            spki,
        ]
        .concat(),
    );
    let cert = der_tlv(0x30, &[tbs, sig_alg, der_tlv(0x03, &[0x00, 0x00])].concat());
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(cert)
    )
}

fn iso_offset(offset_secs: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + offset_secs;
    let days = now / 86400 + 719468;
    let era = days / 146097;
    let day = days - era * 146097;
    let year = (day - day / 1460 + day / 36524 - day / 146096) / 365;
    let mut y = year + era * 400;
    let doy = day - (365 * year + year / 4 - year / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    y += i64::from(m <= 2);
    let s = now.rem_euclid(86400);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

struct TestAssertion<'a> {
    assertion_id: &'a str,
    in_response_to: &'a str,
    issuer: &'a str,
    acs_url: &'a str,
    audience: &'a str,
    subject: &'a str,
    groups: &'a [&'a str],
    not_on_or_after_offset: i64,
}

fn build_signed_saml_response(keypair: &EcdsaKeyPair, opts: &TestAssertion<'_>) -> String {
    let TestAssertion {
        assertion_id,
        in_response_to,
        issuer,
        acs_url,
        audience,
        subject,
        groups,
        not_on_or_after_offset,
    } = *opts;
    let rng = SystemRandom::new();
    let issue_instant = iso_offset(0);
    let not_before = iso_offset(-30);
    let not_after = iso_offset(not_on_or_after_offset);
    let group_values = groups
        .iter()
        .map(|g| format!("<saml:AttributeValue>{g}</saml:AttributeValue>"))
        .collect::<String>();

    let c14n_assertion = format!(
        "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{assertion_id}\" IssueInstant=\"{issue_instant}\" Version=\"2.0\">\
<saml:Issuer>{issuer}</saml:Issuer>\
<saml:Subject><saml:NameID>{subject}</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData InResponseTo=\"{in_response_to}\" NotOnOrAfter=\"{not_after}\" Recipient=\"{acs_url}\"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>\
<saml:Conditions NotBefore=\"{not_before}\" NotOnOrAfter=\"{not_after}\"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>\
<saml:AttributeStatement><saml:Attribute Name=\"groups\">{group_values}</saml:Attribute><saml:Attribute Name=\"email\"><saml:AttributeValue>{subject}</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>\
</saml:Assertion>"
    );

    let digest_b64 = STANDARD.encode(Sha256::digest(c14n_assertion.as_bytes()));
    let c14n_signed_info = format!(
        "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>\
<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"></ds:SignatureMethod>\
<ds:Reference URI=\"#{assertion_id}\">\
<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform></ds:Transforms>\
<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>\
<ds:DigestValue>{digest_b64}</ds:DigestValue>\
</ds:Reference></ds:SignedInfo>"
    );
    let sig_bytes = keypair.sign(&rng, c14n_signed_info.as_bytes()).unwrap();
    let sig_b64 = STANDARD.encode(sig_bytes.as_ref());

    let signature_xml = format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{c14n_signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>"
    );

    let signed_assertion = c14n_assertion.replacen(
        &format!("<saml:Issuer>{issuer}</saml:Issuer>"),
        &format!("<saml:Issuer>{issuer}</saml:Issuer>{signature_xml}"),
        1,
    );

    format!(
        "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_resp1\" InResponseTo=\"{in_response_to}\" Destination=\"{acs_url}\" IssueInstant=\"{issue_instant}\" Version=\"2.0\">\
<saml:Issuer>{issuer}</saml:Issuer>\
<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>\
{signed_assertion}\
</samlp:Response>"
    )
}

#[tokio::test]
async fn saml_sso_scim_enrichment_runtime_rbac_and_viewer_range() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let keypair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let cert_pem = build_p256_cert_pem(keypair.public_key().as_ref());

    let store = Arc::new(Memory::default());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    drop(listener);
    let origin = format!("http://{addr}");

    let mut cfg = Config::new(&origin).unwrap();
    cfg.allow_insecure_loopback = true;
    cfg.bootstrap_admin_password = Some(zeroize::Zeroizing::new("super-secret-admin-pass".into()));
    cfg.console = Some(Arc::new(NullConsole));
    cfg.user_catalog = Some(Arc::new(StubCatalog(vec![
        "finance-ledger".into(),
        "documents".into(),
        "secrets".into(),
    ])));
    cfg.user_files = Some(Arc::new(StubFiles(vec![
        auth::user::storage::Share {
            id: "dataset-team".into(),
            name: "Team Share".into(),
            host: "127.0.0.1".into(),
            port: 2049,
            read_only: false,
            export_path: "/".into(),
        },
        auth::user::storage::Share {
            id: "dataset-priv".into(),
            name: "Private Share".into(),
            host: "127.0.0.1".into(),
            port: 2049,
            read_only: true,
            export_path: "/".into(),
        },
    ])));
    cfg.saml = Some(SamlConfig {
        entity_id: "https://idp.corp.local/saml".into(),
        sso_url: "https://idp.corp.local/sso".into(),
        sp_entity_id: None,
        idp_certificate_pem: cert_pem,
        groups_attribute: "groups".into(),
        roles_attribute: "roles".into(),
        email_attribute: "email".into(),
        name_attribute: "displayName".into(),
        clock_skew_secs: 60,
        label: Some("Corp SAML".into()),
    });
    cfg.scim = ScimConfig {
        enabled: true,
        static_bearer_token: None,
        max_users: 64,
        max_groups: 32,
        max_tokens: 8,
    };
    cfg.rbac = Some(Arc::new(
        auth::rbac::Policy::new(auth::rbac::Settings {
            scopes: vec!["groups".into(), "scim_groups".into()],
            default_role: None,
            policy_csv: "\
g, groups:finance-readers, role:finance-ro
g, scim_groups:team-share-editors, role:share-rw
p, role:finance-ro, buckets, get, finance-ledger, allow
p, role:finance-ro, objects, get, finance-ledger/2026/*, allow
p, role:finance-ro, objects, get, finance-ledger/2026/payroll/*, deny
p, role:share-rw, shares, get, dataset-team, allow
p, role:share-rw, files, *, dataset-team/*, allow"
                .into(),
        })
        .unwrap(),
    ));

    let authority = Authority::new(store, cfg).await.unwrap();
    let server = authority.clone().serve(addr).await.unwrap();
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. SAML SP metadata endpoint
    let meta = client
        .get(format!("{origin}/auth/saml/metadata"))
        .send()
        .await
        .unwrap();
    assert_eq!(meta.status(), 200);
    let meta_xml = meta.text().await.unwrap();
    assert!(meta_xml.contains(&format!("{origin}/auth/saml/acs")));

    // 2. Local admin login -> issue SCIM bearer token -> create SCIM User + Group
    let login_res = client
        .post(format!("{origin}/auth/local/login"))
        .header("origin", &origin)
        .json(&json!({"username": "admin", "password": "super-secret-admin-pass"}))
        .send()
        .await
        .unwrap();
    assert_eq!(login_res.status(), 200);
    let admin_sess: Value = login_res.json().await.unwrap();
    let admin_cookie = format!("gamja_session={}", admin_sess["cookie"].as_str().unwrap());
    let admin_csrf = admin_sess["csrf_token"].as_str().unwrap().to_owned();

    let tok_res = client
        .post(format!("{origin}/auth/scim/tokens"))
        .header("origin", &origin)
        .header("cookie", &admin_cookie)
        .header("x-csrf-token", &admin_csrf)
        .json(&json!({"name": "okta-sync"}))
        .send()
        .await
        .unwrap();
    assert_eq!(tok_res.status(), 200);
    let tok_json: Value = tok_res.json().await.unwrap();
    let tok_id = tok_json["id"].as_str().unwrap().to_owned();
    let scim_bearer = tok_json["token"].as_str().unwrap().to_owned();

    // Missing/wrong SCIM bearer fails closed
    assert_eq!(
        client
            .get(format!("{origin}/scim/v2/Users"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // Provision SCIM user alice@corp.io and add her to team-share-editors group
    let scim_user_res = client
        .post(format!("{origin}/scim/v2/Users"))
        .bearer_auth(&scim_bearer)
        .json(&json!({
            "userName": "alice@corp.io",
            "externalId": "alice@corp.io",
            "displayName": "Alice Auditor",
            "active": true,
            "emails": [{"value": "alice@corp.io", "primary": true}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(scim_user_res.status(), 201);
    let scim_user: Value = scim_user_res.json().await.unwrap();
    let scim_user_id = scim_user["id"].as_str().unwrap().to_owned();

    let scim_grp_res = client
        .post(format!("{origin}/scim/v2/Groups"))
        .bearer_auth(&scim_bearer)
        .json(&json!({
            "displayName": "team-share-editors",
            "members": [{"value": scim_user_id, "display": "Alice Auditor"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(scim_grp_res.status(), 201);

    // 3. SAML start -> signed ACS callback
    let start_res = client
        .get(format!("{origin}/auth/saml/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(start_res.status(), 302);
    let pending_cookie = start_res
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let loc = url::Url::parse(
        start_res
            .headers()
            .get("location")
            .unwrap()
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let relay_state = loc
        .query_pairs()
        .find(|(k, _)| k == "RelayState")
        .unwrap()
        .1
        .into_owned();
    let req_id = format!("_{relay_state}");
    let acs_url = format!("{origin}/auth/saml/acs");
    let sp_entity = format!("{origin}/auth/saml/metadata");

    // 3a. Tampered assertion must fail
    let bad_xml = build_signed_saml_response(
        &keypair,
        &TestAssertion {
            assertion_id: "_assert1",
            in_response_to: &req_id,
            issuer: "https://idp.corp.local/saml",
            acs_url: &acs_url,
            audience: &sp_entity,
            subject: "alice@corp.io",
            groups: &["finance-readers"],
            not_on_or_after_offset: 300,
        },
    )
    .replace("finance-readers", "admin-tampered");
    // Consume a flow for tampered test? No — verify without consuming flow first or test with fresh flow:
    let acs_tampered = client
        .post(&acs_url)
        .header("cookie", &pending_cookie)
        .form(&[
            ("SAMLResponse", STANDARD.encode(bad_xml.as_bytes())),
            ("RelayState", relay_state.clone()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(acs_tampered.status(), 401);

    // Re-issue clean SAML flow for valid login + range check
    let start2 = client
        .get(format!("{origin}/auth/saml/start"))
        .send()
        .await
        .unwrap();
    let pending2 = start2
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let loc2 =
        url::Url::parse(start2.headers().get("location").unwrap().to_str().unwrap()).unwrap();
    let rs2 = loc2
        .query_pairs()
        .find(|(k, _)| k == "RelayState")
        .unwrap()
        .1
        .into_owned();
    let req2 = format!("_{rs2}");
    let good_xml = build_signed_saml_response(
        &keypair,
        &TestAssertion {
            assertion_id: "_assert2",
            in_response_to: &req2,
            issuer: "https://idp.corp.local/saml",
            acs_url: &acs_url,
            audience: &sp_entity,
            subject: "alice@corp.io",
            groups: &["finance-readers"],
            not_on_or_after_offset: 300,
        },
    );
    let acs_ok = client
        .post(&acs_url)
        .header("cookie", &pending2)
        .form(&[
            ("SAMLResponse", STANDARD.encode(good_xml.as_bytes())),
            ("RelayState", rs2),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(acs_ok.status(), 200);
    let alice_sess: Value = acs_ok.json().await.unwrap();
    assert_eq!(alice_sess["provider"], "saml");
    assert_eq!(alice_sess["is_admin"], false);
    let alice_cookie = format!("gamja_session={}", alice_sess["cookie"].as_str().unwrap());

    // Viewer range combines SAML assertion group (finance-ledger) + SCIM group (dataset-team) without leaking secrets/dataset-priv!
    let vr = &alice_sess["viewer_range"];
    assert_eq!(vr["scim_managed"], true);
    assert_eq!(vr["spaces"]["buckets"]["count"], 1);
    assert_eq!(
        vr["spaces"]["buckets"]["targets"][0]["name"],
        "finance-ledger"
    );
    assert_eq!(vr["spaces"]["files"]["count"], 1);
    assert_eq!(vr["spaces"]["files"]["targets"][0]["id"], "dataset-team");

    // 4. Runtime RBAC update + Simulator check
    let sim_res = client
        .post(format!("{origin}/auth/rbac/simulate"))
        .header("origin", &origin)
        .header("cookie", &admin_cookie)
        .header("x-csrf-token", &admin_csrf)
        .json(&json!({
            "subject": "preview",
            "provider": "oidc",
            "groups": ["docs-only"],
            "draft_settings": {
                "scopes": ["groups"],
                "default_role": null,
                "policy_csv": "g, groups:docs-only, role:docs\np, role:docs, buckets, get, documents, allow\np, role:docs, objects, get, documents/*, allow"
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(sim_res.status(), 200);
    let sim_json: Value = sim_res.json().await.unwrap();
    assert_eq!(sim_json["spaces"]["buckets"]["count"], 1);
    assert_eq!(
        sim_json["spaces"]["buckets"]["targets"][0]["name"],
        "documents"
    );
    assert_eq!(sim_json["access_level"], "read_only");

    // 5. SCIM deprovisioning (PATCH active = false) immediately terminates Alice's live session!
    let patch_res = client
        .patch(format!("{origin}/scim/v2/Users/{scim_user_id}"))
        .bearer_auth(&scim_bearer)
        .json(&json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": false}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(patch_res.status(), 200);

    assert_eq!(
        client
            .get(format!("{origin}/auth/range"))
            .header("cookie", &alice_cookie)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    // 6. Revoking SCIM bearer token immediately blocks /scim/v2/*
    let revoke_res = client
        .post(format!("{origin}/auth/scim/tokens/revoke"))
        .header("origin", &origin)
        .header("cookie", &admin_cookie)
        .header("x-csrf-token", &admin_csrf)
        .json(&json!({"id": tok_id}))
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_res.status(), 204);
    assert_eq!(
        client
            .get(format!("{origin}/scim/v2/Users"))
            .bearer_auth(&scim_bearer)
            .send()
            .await
            .unwrap()
            .status(),
        401
    );

    server.shutdown().await.unwrap();
    let _ = URL_SAFE_NO_PAD;
}

fn sign_c14n_element(keypair: &EcdsaKeyPair, c14n_target: &str, target_id: &str) -> String {
    let rng = SystemRandom::new();
    let digest_b64 = STANDARD.encode(Sha256::digest(c14n_target.as_bytes()));
    let c14n_signed_info = format!(
        "<ds:SignedInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">\
<ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:CanonicalizationMethod>\
<ds:SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256\"></ds:SignatureMethod>\
<ds:Reference URI=\"#{target_id}\">\
<ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></ds:Transform><ds:Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></ds:Transform></ds:Transforms>\
<ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></ds:DigestMethod>\
<ds:DigestValue>{digest_b64}</ds:DigestValue>\
</ds:Reference></ds:SignedInfo>"
    );
    let sig_bytes = keypair.sign(&rng, c14n_signed_info.as_bytes()).unwrap();
    let sig_b64 = STANDARD.encode(sig_bytes.as_ref());
    format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{c14n_signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>"
    )
}

fn build_c14n_assertion(
    assertion_id: &str,
    issuer: &str,
    subject: &str,
    subject_confirmation_xml: &str,
    audience: &str,
    not_after_offset: i64,
) -> String {
    let issue_instant = iso_offset(0);
    let not_before = iso_offset(-30);
    let not_after = iso_offset(not_after_offset);
    format!(
        "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{assertion_id}\" IssueInstant=\"{issue_instant}\" Version=\"2.0\">\
<saml:Issuer>{issuer}</saml:Issuer>\
<saml:Subject><saml:NameID>{subject}</saml:NameID>{subject_confirmation_xml}</saml:Subject>\
<saml:Conditions NotBefore=\"{not_before}\" NotOnOrAfter=\"{not_after}\"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>\
<saml:AttributeStatement><saml:Attribute Name=\"groups\"><saml:AttributeValue>finance-readers</saml:AttributeValue></saml:Attribute></saml:AttributeStatement>\
</saml:Assertion>"
    )
}

fn wrap_saml_response(
    response_id: &str,
    in_response_to: &str,
    acs_url: &str,
    issuer: &str,
    body_xml: &str,
) -> String {
    let issue_instant = iso_offset(0);
    format!(
        "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" Destination=\"{acs_url}\" ID=\"{response_id}\" InResponseTo=\"{in_response_to}\" IssueInstant=\"{issue_instant}\" Version=\"2.0\">\
<saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">{issuer}</saml:Issuer>\
<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"></samlp:StatusCode></samlp:Status>\
{body_xml}\
</samlp:Response>"
    )
}

async fn submit_saml_xml(
    authority: &Authority,
    build_xml: impl FnOnce(&str) -> String,
) -> Result<auth::ConsoleSession> {
    let start = authority.saml_start().await.unwrap();
    let loc = url::Url::parse(&start.authorization_url).unwrap();
    let relay_state = loc
        .query_pairs()
        .find(|(k, _)| k == "RelayState")
        .unwrap()
        .1
        .into_owned();
    let req_id = format!("_{relay_state}");
    let xml = build_xml(&req_id);
    authority
        .saml_acs(
            &STANDARD.encode(xml.as_bytes()),
            Some(&relay_state),
            &start.pending_cookie,
        )
        .await
}

#[tokio::test]
async fn saml_xsw_and_mandatory_subject_confirmation_hardening() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let keypair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let cert_pem = build_p256_cert_pem(keypair.public_key().as_ref());

    let origin = "http://127.0.0.1:18443";
    let acs_url = format!("{origin}/auth/saml/acs");
    let sp_entity = format!("{origin}/auth/saml/metadata");
    let issuer = "https://idp.corp.local/saml";

    let mut cfg = Config::new(origin).unwrap();
    cfg.allow_insecure_loopback = true;
    cfg.bootstrap_admin_password = Some(zeroize::Zeroizing::new("super-secret-admin-pass".into()));
    cfg.console = Some(Arc::new(NullConsole));
    cfg.saml = Some(SamlConfig {
        entity_id: issuer.into(),
        sso_url: "https://idp.corp.local/sso".into(),
        sp_entity_id: None,
        idp_certificate_pem: cert_pem,
        groups_attribute: "groups".into(),
        roles_attribute: "roles".into(),
        email_attribute: "email".into(),
        name_attribute: "displayName".into(),
        clock_skew_secs: 60,
        label: Some("Corp SAML".into()),
    });
    cfg.rbac = Some(Arc::new(
        auth::rbac::Policy::new(auth::rbac::Settings {
            scopes: vec!["groups".into()],
            default_role: None,
            policy_csv: "g, groups:finance-readers, role:finance-ro\np, role:finance-ro, buckets, get, finance-ledger, allow"
                .into(),
        })
        .unwrap(),
    ));

    let authority = Authority::new(Arc::new(Memory::default()), cfg)
        .await
        .unwrap();

    let valid_sc = |req_id: &str, noa_offset: i64| {
        let not_after = iso_offset(noa_offset);
        format!(
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
<saml:SubjectConfirmationData InResponseTo=\"{req_id}\" NotOnOrAfter=\"{not_after}\" Recipient=\"{acs_url}\"></saml:SubjectConfirmationData>\
</saml:SubjectConfirmation>"
        )
    };

    let sign_assertion = |c14n_assertion: &str, assertion_id: &str| {
        let sig = sign_c14n_element(&keypair, c14n_assertion, assertion_id);
        c14n_assertion.replacen(
            &format!("<saml:Issuer>{issuer}</saml:Issuer>"),
            &format!("<saml:Issuer>{issuer}</saml:Issuer>{sig}"),
            1,
        )
    };

    // 1. Single-Assertion signed Response with complete valid SubjectConfirmationData -> succeeds.
    let ok_res = submit_saml_xml(&authority, |req_id| {
        let a = build_c14n_assertion(
            "_a_ok",
            issuer,
            "alice@corp.io",
            &valid_sc(req_id, 300),
            &sp_entity,
            300,
        );
        wrap_saml_response(
            "_r_ok",
            req_id,
            &acs_url,
            issuer,
            &sign_assertion(&a, "_a_ok"),
        )
    })
    .await;
    assert!(ok_res.is_ok());

    // 2. Response with 2 Assertions (valid signed + injected unsigned) -> rejected.
    let two_assertions_res = submit_saml_xml(&authority, |req_id| {
        let signed_a = sign_assertion(
            &build_c14n_assertion(
                "_a_signed",
                issuer,
                "alice@corp.io",
                &valid_sc(req_id, 300),
                &sp_entity,
                300,
            ),
            "_a_signed",
        );
        let unsigned_evil = build_c14n_assertion(
            "_a_evil",
            issuer,
            "evil@corp.io",
            &valid_sc(req_id, 300),
            &sp_entity,
            300,
        );
        wrap_saml_response(
            "_r_two_a",
            req_id,
            &acs_url,
            issuer,
            &format!("{signed_a}{unsigned_evil}"),
        )
    })
    .await;
    assert!(matches!(two_assertions_res, Err(Error::Unauthorized)));

    // 2b. Unsigned injected Assertion first + valid signed Assertion second -> rejected.
    let evil_first_res = submit_saml_xml(&authority, |req_id| {
        let signed_a = sign_assertion(
            &build_c14n_assertion(
                "_a_signed2",
                issuer,
                "alice@corp.io",
                &valid_sc(req_id, 300),
                &sp_entity,
                300,
            ),
            "_a_signed2",
        );
        let unsigned_evil = build_c14n_assertion(
            "_a_evil2",
            issuer,
            "evil@corp.io",
            &valid_sc(req_id, 300),
            &sp_entity,
            300,
        );
        wrap_saml_response(
            "_r_evil_first",
            req_id,
            &acs_url,
            issuer,
            &format!("{unsigned_evil}{signed_a}"),
        )
    })
    .await;
    assert!(matches!(evil_first_res, Err(Error::Unauthorized)));

    // 2c. Nested extra Assertion inside Extensions -> rejected.
    let nested_extra_res = submit_saml_xml(&authority, |req_id| {
        let signed_a = sign_assertion(
            &build_c14n_assertion(
                "_a_signed3",
                issuer,
                "alice@corp.io",
                &valid_sc(req_id, 300),
                &sp_entity,
                300,
            ),
            "_a_signed3",
        );
        let nested_a = build_c14n_assertion(
            "_a_nested",
            issuer,
            "evil@corp.io",
            &valid_sc(req_id, 300),
            &sp_entity,
            300,
        );
        wrap_saml_response(
            "_r_nested_a",
            req_id,
            &acs_url,
            issuer,
            &format!("<samlp:Extensions>{nested_a}</samlp:Extensions>{signed_a}"),
        )
    })
    .await;
    assert!(matches!(nested_extra_res, Err(Error::Unauthorized)));

    // 2d. Single Assertion hidden inside Extensions (not direct child of Response) -> rejected.
    let non_direct_assertion_res = submit_saml_xml(&authority, |req_id| {
        let signed_a = sign_assertion(
            &build_c14n_assertion(
                "_a_hidden",
                issuer,
                "alice@corp.io",
                &valid_sc(req_id, 300),
                &sp_entity,
                300,
            ),
            "_a_hidden",
        );
        wrap_saml_response(
            "_r_hidden_a",
            req_id,
            &acs_url,
            issuer,
            &format!("<samlp:Extensions>{signed_a}</samlp:Extensions>"),
        )
    })
    .await;
    assert!(matches!(non_direct_assertion_res, Err(Error::Unauthorized)));

    // 3. Assertion with 2 Signature elements -> rejected.
    let two_assertion_sigs_res = submit_saml_xml(&authority, |req_id| {
        let c14n_a = build_c14n_assertion(
            "_a_2sig",
            issuer,
            "alice@corp.io",
            &valid_sc(req_id, 300),
            &sp_entity,
            300,
        );
        let sig = sign_c14n_element(&keypair, &c14n_a, "_a_2sig");
        let doubled = c14n_a.replacen(
            &format!("<saml:Issuer>{issuer}</saml:Issuer>"),
            &format!("<saml:Issuer>{issuer}</saml:Issuer>{sig}{sig}"),
            1,
        );
        wrap_saml_response("_r_2asig", req_id, &acs_url, issuer, &doubled)
    })
    .await;
    assert!(matches!(two_assertion_sigs_res, Err(Error::Unauthorized)));

    // 3b. Response with 2 Signature elements -> rejected.
    let two_response_sigs_res = submit_saml_xml(&authority, |req_id| {
        let c14n_a = build_c14n_assertion(
            "_a_resp2sig",
            issuer,
            "alice@corp.io",
            &valid_sc(req_id, 300),
            &sp_entity,
            300,
        );
        let c14n_r = wrap_saml_response("_r_2rsig", req_id, &acs_url, issuer, &c14n_a);
        let r_sig = sign_c14n_element(&keypair, &c14n_r, "_r_2rsig");
        c14n_r.replacen(
            "</saml:Issuer>",
            &format!("</saml:Issuer>{r_sig}{r_sig}"),
            1,
        )
    })
    .await;
    assert!(matches!(two_response_sigs_res, Err(Error::Unauthorized)));

    // 4. Assertion-only signed Response missing SubjectConfirmationData or its required attributes -> rejected.
    let not_after = iso_offset(300);
    let expired_noa = iso_offset(-120);
    let invalid_confirmations = [
        String::new(),
        "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"></saml:SubjectConfirmation>".to_owned(),
        format!(
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
<saml:SubjectConfirmationData NotOnOrAfter=\"{not_after}\" Recipient=\"{acs_url}\"></saml:SubjectConfirmationData>\
</saml:SubjectConfirmation>"
        ),
        format!(
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
<saml:SubjectConfirmationData InResponseTo=\"_wrong_request_id\" NotOnOrAfter=\"{not_after}\" Recipient=\"{acs_url}\"></saml:SubjectConfirmationData>\
</saml:SubjectConfirmation>"
        ),
        format!(
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
<saml:SubjectConfirmationData InResponseTo=\"__REQ_ID__\" NotOnOrAfter=\"{not_after}\"></saml:SubjectConfirmationData>\
</saml:SubjectConfirmation>"
        ),
        format!(
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
<saml:SubjectConfirmationData InResponseTo=\"__REQ_ID__\" NotOnOrAfter=\"{not_after}\" Recipient=\"https://evil.example/acs\"></saml:SubjectConfirmationData>\
</saml:SubjectConfirmation>"
        ),
        format!(
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
<saml:SubjectConfirmationData InResponseTo=\"__REQ_ID__\" Recipient=\"{acs_url}\"></saml:SubjectConfirmationData>\
</saml:SubjectConfirmation>"
        ),
        format!(
            "<saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">\
<saml:SubjectConfirmationData InResponseTo=\"__REQ_ID__\" NotOnOrAfter=\"{expired_noa}\" Recipient=\"{acs_url}\"></saml:SubjectConfirmationData>\
</saml:SubjectConfirmation>"
        ),
    ];
    for (idx, sc_template) in invalid_confirmations.iter().enumerate() {
        let res = submit_saml_xml(&authority, |req_id| {
            let sc_xml = sc_template.replace("__REQ_ID__", req_id);
            let assertion_id = format!("_a_scd_{idx}");
            let c14n_a = build_c14n_assertion(
                &assertion_id,
                issuer,
                "alice@corp.io",
                &sc_xml,
                &sp_entity,
                300,
            );
            wrap_saml_response(
                &format!("_r_scd_{idx}"),
                req_id,
                &acs_url,
                issuer,
                &sign_assertion(&c14n_a, &assertion_id),
            )
        })
        .await;
        assert!(
            matches!(res, Err(Error::Unauthorized)),
            "expected Unauthorized for SubjectConfirmation case {idx}"
        );
    }

    // 5. Response-only signed Response: valid SubjectConfirmationData succeeds, missing fails.
    let resp_only_ok = submit_saml_xml(&authority, |req_id| {
        let c14n_a = build_c14n_assertion(
            "_a_ro_ok",
            issuer,
            "alice@corp.io",
            &valid_sc(req_id, 300),
            &sp_entity,
            300,
        );
        let c14n_r = wrap_saml_response("_r_ro_ok", req_id, &acs_url, issuer, &c14n_a);
        let r_sig = sign_c14n_element(&keypair, &c14n_r, "_r_ro_ok");
        c14n_r.replacen("</saml:Issuer>", &format!("</saml:Issuer>{r_sig}"), 1)
    })
    .await;
    assert!(resp_only_ok.is_ok());

    let resp_only_missing_scd = submit_saml_xml(&authority, |req_id| {
        let c14n_a = build_c14n_assertion(
            "_a_ro_missing",
            issuer,
            "alice@corp.io",
            "",
            &sp_entity,
            300,
        );
        let c14n_r = wrap_saml_response("_r_ro_missing", req_id, &acs_url, issuer, &c14n_a);
        let r_sig = sign_c14n_element(&keypair, &c14n_r, "_r_ro_missing");
        c14n_r.replacen("</saml:Issuer>", &format!("</saml:Issuer>{r_sig}"), 1)
    })
    .await;
    assert!(matches!(resp_only_missing_scd, Err(Error::Unauthorized)));
}
