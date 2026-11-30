#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
use auth::{Authority, Config, SamlConfig, user::registry::Grants};
use base64::{Engine, engine::general_purpose::STANDARD};
use contracts::{
    StateCondition, StateMutation, StatePage, StateStore,
    registry::{Descriptor, Image, Manifest, Page as RegPage, Registry as ContractsRegistry},
    usage::{
        StorageSpaceKind, StorageSpaceUsage, StorageUsageProvider, StorageUsageReport,
        StorageUsageSummary, UsageScope,
    },
};
use model::{ChunkId, Error, Result};
use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use serde_json::Value;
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
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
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
        for c in changes {
            let current = data.get(&c.key);
            let ok = match c.condition {
                StateCondition::Any => true,
                StateCondition::Missing => current.is_none(),
                StateCondition::Revision(rev) => {
                    current.is_some_and(|v| ChunkId::from_bytes(v) == rev)
                }
            };
            if !ok {
                return Err(Error::Conflict("CAS".into()));
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => {
                    data.insert(c.key.clone(), v.clone());
                }
                None => {
                    data.remove(&c.key);
                }
            }
        }
        Ok(())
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

struct MockCatalog {
    buckets: BTreeMap<String, Vec<(String, u64)>>,
}
impl auth::user::Catalog for MockCatalog {
    fn buckets(&self) -> Vec<String> {
        self.buckets.keys().cloned().collect()
    }
    fn list(
        &self,
        bucket: &str,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<auth::user::Page> {
        let Some(entries) = self.buckets.get(bucket) else {
            return Err(Error::NotFound);
        };
        let mut items: Vec<_> = entries
            .iter()
            .filter(|(k, _)| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit + 1)
            .map(|(k, size)| auth::user::Entry {
                key: k.clone(),
                size: *size,
                modified_unix_seconds: Some(1_700_000_000),
                version: Some("v1".into()),
                content_hash: None,
            })
            .collect();
        let next_cursor = if items.len() > limit {
            items.pop();
            items.last().map(|e| e.key.clone())
        } else {
            None
        };
        Ok(auth::user::Page {
            objects: items,
            next_cursor,
        })
    }
}

struct MockFiles {
    shares: Vec<auth::user::storage::Share>,
    tree: BTreeMap<(String, String), Vec<auth::user::storage::Node>>,
}
impl auth::user::storage::Storage for MockFiles {
    fn shares(&self) -> Vec<auth::user::storage::Share> {
        self.shares.clone()
    }
    fn list(
        &self,
        share: &str,
        path: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<auth::user::storage::Directory> {
        let entries = self
            .tree
            .get(&(share.to_owned(), path.to_owned()))
            .cloned()
            .unwrap_or_default();
        let mut filtered: Vec<_> = entries
            .into_iter()
            .filter(|e| after.is_none_or(|a| e.name.as_str() > a))
            .take(limit + 1)
            .collect();
        let next_cursor = if filtered.len() > limit {
            filtered.pop();
            filtered.last().map(|e| e.name.clone())
        } else {
            None
        };
        Ok(auth::user::storage::Directory {
            version: "1:1:1".into(),
            entries: filtered,
            next_cursor,
        })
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

type MockManifest = (String, u64, Vec<(String, u64)>);

struct MockRegistry {
    repos: Vec<String>,
    manifests: BTreeMap<String, Vec<MockManifest>>,
}
impl ContractsRegistry for MockRegistry {
    fn repositories(&self, _: &str, after: Option<&str>, limit: usize) -> Result<RegPage<String>> {
        let mut items: Vec<_> = self
            .repos
            .iter()
            .filter(|r| after.is_none_or(|a| r.as_str() > a))
            .take(limit + 1)
            .cloned()
            .collect();
        let next_cursor = if items.len() > limit {
            items.pop();
            items.last().cloned()
        } else {
            None
        };
        Ok(RegPage { items, next_cursor })
    }
    fn images(
        &self,
        repository: &str,
        _: bool,
        after: Option<&str>,
        limit: usize,
    ) -> Result<RegPage<Image>> {
        let list = self.manifests.get(repository).cloned().unwrap_or_default();
        let mut items: Vec<_> = list
            .into_iter()
            .filter(|(d, _, _)| after.is_none_or(|a| d.as_str() > a))
            .take(limit + 1)
            .map(|(digest, manifest_bytes, _)| Image {
                reference: digest.clone(),
                digest,
                revision: "1".into(),
                media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                manifest_bytes,
            })
            .collect();
        let next_cursor = if items.len() > limit {
            items.pop();
            items.last().map(|i| i.digest.clone())
        } else {
            None
        };
        Ok(RegPage { items, next_cursor })
    }
    fn manifest(&self, repository: &str, reference: &str) -> Result<Manifest> {
        let list = self.manifests.get(repository).ok_or(Error::NotFound)?;
        let (digest, manifest_bytes, layers) = list
            .iter()
            .find(|(d, _, _)| d == reference)
            .ok_or(Error::NotFound)?;
        Ok(Manifest {
            image: Image {
                reference: digest.clone(),
                digest: digest.clone(),
                revision: "1".into(),
                media_type: "application/vnd.oci.image.manifest.v1+json".into(),
                manifest_bytes: *manifest_bytes,
            },
            image_bytes: Some(layers.iter().map(|(_, s)| *s).sum()),
            created: None,
            platforms: Vec::new(),
            layers: layers
                .iter()
                .map(|(d, s)| Descriptor {
                    digest: d.clone(),
                    media_type: "application/vnd.oci.image.layer.v1.tar+gzip".into(),
                    size: *s,
                })
                .collect(),
            descriptors_truncated: false,
            artifact_type: None,
            subject: None,
            annotations: BTreeMap::new(),
            manifest_preview: String::new(),
            manifest_truncated: false,
        })
    }
    fn create_repository(&self, _: &str) -> Result<()> {
        Err(Error::Unauthorized)
    }
    fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
        Err(Error::Unauthorized)
    }
}
impl auth::user::registry::Registry for MockRegistry {
    fn endpoint(&self) -> &str {
        "http://127.0.0.1:5000"
    }
    fn policy_revision(&self) -> &str {
        "rev-1"
    }
    fn grants(&self, identity: &auth::identity::Identity, repository: Option<&str>) -> Grants {
        let is_team_a = identity.groups.iter().any(|g| g == "team-a");
        if !is_team_a {
            return Grants::default();
        }
        let repo_ok = repository.is_some_and(|r| r.starts_with("team-a/"));
        Grants {
            any_access: true,
            any_pull: true,
            any_push: false,
            catalog: true,
            pull: repo_ok,
            push: false,
            delete: false,
            pull_aliases: vec!["team-a-pull".into()],
            push_aliases: Vec::new(),
        }
    }
}

/// Deliberately ignores `UsageScope` and returns ALL spaces (including unauthorized ones with
/// huge byte counts and `truncated: true`) to prove `Authority` strictly filters and recomputes.
struct LeakyMockUsageProvider {
    spaces: Vec<StorageSpaceUsage>,
}
impl StorageUsageProvider for LeakyMockUsageProvider {
    fn collect_usage(&self, _scope: &UsageScope) -> Result<StorageUsageReport> {
        let summary = StorageUsageSummary::from_spaces(&self.spaces, false, 1_794_582_000_000);
        Ok(StorageUsageReport {
            summary,
            spaces: self.spaces.clone(),
        })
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

struct SamlAssertionSpec<'a> {
    assertion_id: &'a str,
    in_response_to: &'a str,
    issuer: &'a str,
    acs_url: &'a str,
    audience: &'a str,
    subject: &'a str,
    groups: &'a [&'a str],
}

fn build_signed_saml_response(keypair: &EcdsaKeyPair, spec: &SamlAssertionSpec<'_>) -> String {
    let SamlAssertionSpec {
        assertion_id,
        in_response_to,
        issuer,
        acs_url,
        audience,
        subject,
        groups,
    } = *spec;
    let rng = SystemRandom::new();
    let issue_instant = iso_offset(0);
    let not_before = iso_offset(-30);
    let not_after = iso_offset(300);
    let group_values = groups
        .iter()
        .map(|g| format!("<saml:AttributeValue>{g}</saml:AttributeValue>"))
        .collect::<String>();

    let c14n_assertion = format!(
        "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"{assertion_id}\" IssueInstant=\"{issue_instant}\" Version=\"2.0\">\
<saml:Issuer>{issuer}</saml:Issuer>\
<saml:Subject><saml:NameID>{subject}</saml:NameID><saml:SubjectConfirmation Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\"><saml:SubjectConfirmationData InResponseTo=\"{in_response_to}\" NotOnOrAfter=\"{not_after}\" Recipient=\"{acs_url}\"></saml:SubjectConfirmationData></saml:SubjectConfirmation></saml:Subject>\
<saml:Conditions NotBefore=\"{not_before}\" NotOnOrAfter=\"{not_after}\"><saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction></saml:Conditions>\
<saml:AttributeStatement><saml:Attribute Name=\"groups\">{group_values}</saml:Attribute></saml:AttributeStatement>\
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
</ds:Reference>\
</ds:SignedInfo>"
    );
    let sig = keypair.sign(&rng, c14n_signed_info.as_bytes()).unwrap();
    let sig_b64 = STANDARD.encode(sig.as_ref());
    let signature_xml = format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\">{c14n_signed_info}<ds:SignatureValue>{sig_b64}</ds:SignatureValue></ds:Signature>"
    );
    let signed_assertion = c14n_assertion.replacen(
        "</saml:Issuer>",
        &format!("</saml:Issuer>{signature_xml}"),
        1,
    );
    let resp = format!(
        "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" ID=\"_resp_{assertion_id}\" InResponseTo=\"{in_response_to}\" Version=\"2.0\" IssueInstant=\"{issue_instant}\" Destination=\"{acs_url}\">\
<saml:Issuer xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\">{issuer}</saml:Issuer>\
<samlp:Status><samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>\
{signed_assertion}\
</samlp:Response>"
    );
    STANDARD.encode(resp.as_bytes())
}

async fn saml_login(
    authority: &Authority,
    keypair: &EcdsaKeyPair,
    issuer: &str,
    acs_url: &str,
    audience: &str,
    subject: &str,
    groups: &[&str],
) -> String {
    let start = authority.saml_start().await.unwrap();
    let req_id = url::Url::parse(&start.authorization_url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "SAMLRequest")
        .map(|(_, v)| {
            let xml = String::from_utf8(STANDARD.decode(v.as_bytes()).unwrap()).unwrap();
            let marker = "ID=\"";
            let pos = xml.find(marker).unwrap() + marker.len();
            let end = xml[pos..].find('"').unwrap();
            xml[pos..pos + end].to_owned()
        })
        .unwrap();
    let assertion_id = format!("_assert_{subject}");
    let assertion = build_signed_saml_response(
        keypair,
        &SamlAssertionSpec {
            assertion_id: &assertion_id,
            in_response_to: &req_id,
            issuer,
            acs_url,
            audience,
            subject,
            groups,
        },
    );
    let session = authority
        .saml_acs(&assertion, None, &start.pending_cookie)
        .await
        .unwrap();
    session.cookie
}

#[tokio::test]
async fn user_usage_strictly_enforces_rbac_and_never_leaks_unauthorized_spaces() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let keypair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let cert_pem = build_p256_cert_pem(keypair.public_key().as_ref());

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    drop(listener);
    let origin = format!("http://{addr}");
    let acs_url = format!("{origin}/auth/saml/acs");
    let issuer = "https://idp.example.test/saml";
    let audience = format!("{origin}/auth/saml/metadata");

    let mut cfg = Config::new(&origin).unwrap();
    cfg.allow_insecure_loopback = true;
    cfg.bootstrap_admin_password = Some(zeroize::Zeroizing::new("StrongPass!123456".into()));
    cfg.console = Some(Arc::new(NullConsole));
    cfg.saml = Some(SamlConfig {
        entity_id: issuer.into(),
        sso_url: "https://idp.example.test/sso".into(),
        idp_certificate_pem: cert_pem,
        sp_entity_id: Some(audience.clone()),
        groups_attribute: "groups".into(),
        roles_attribute: "roles".into(),
        email_attribute: "email".into(),
        name_attribute: "displayName".into(),
        clock_skew_secs: 60,
        label: Some("Test SAML".into()),
    });
    cfg.rbac = Some(Arc::new(
        auth::rbac::Policy::new(auth::rbac::Settings {
            scopes: vec!["groups".into()],
            default_role: None,
            policy_csv: "\
                p, role:team-a, buckets, get, team-a, allow\n\
                p, role:team-a, objects, get, team-a/*, allow\n\
                p, role:team-a, objects, put, team-a/*, allow\n\
                p, role:team-a, buckets, get, shared, allow\n\
                p, role:team-a, objects, get, shared/public/*, allow\n\
                p, role:team-a, shares, get, share-a, allow\n\
                p, role:team-a, files, list, share-a/*, allow\n\
                p, role:team-a, files, get, share-a/*, allow\n\
                p, role:team-a, registry, catalog, *, allow\n\
                p, role:team-a, registry, pull, team-a/*, allow\n\
                g, groups:team-a, role:team-a\n"
                .into(),
        })
        .unwrap(),
    ));

    let mut bucket_map = BTreeMap::new();
    bucket_map.insert("team-a".into(), vec![("a.bin".into(), 1000)]);
    bucket_map.insert(
        "shared".into(),
        vec![
            ("private/secret.bin".into(), 999_999),
            ("public/doc.txt".into(), 250),
        ],
    );
    bucket_map.insert(
        "secret-bucket".into(),
        vec![("top-secret".into(), 8_888_888)],
    );
    cfg.user_catalog = Some(Arc::new(MockCatalog {
        buckets: bucket_map,
    }));

    let mut file_tree = BTreeMap::new();
    file_tree.insert(
        ("share-a".into(), String::new()),
        vec![auth::user::storage::Node {
            name: "readme.md".into(),
            kind: "file".into(),
            size: 400,
            modified_unix_seconds: 1_700_000_000,
            mode: 0o644,
            uid: 0,
            gid: 0,
            version: "1:1:1".into(),
        }],
    );
    cfg.user_files = Some(Arc::new(MockFiles {
        shares: vec![
            auth::user::storage::Share {
                id: "share-a".into(),
                name: "Team A Share".into(),
                host: "127.0.0.1".into(),
                port: 2049,
                read_only: false,
                export_path: "/team-a".into(),
            },
            auth::user::storage::Share {
                id: "share-secret".into(),
                name: "Executive Secret".into(),
                host: "127.0.0.1".into(),
                port: 2049,
                read_only: false,
                export_path: "/secret".into(),
            },
        ],
        tree: file_tree,
    }));

    let mut manifests = BTreeMap::new();
    manifests.insert(
        "team-a/app".into(),
        vec![(
            "sha256:aaa".into(),
            128,
            vec![("sha256:layer1".into(), 2048)],
        )],
    );
    manifests.insert(
        "corp/secret".into(),
        vec![(
            "sha256:bbb".into(),
            128,
            vec![("sha256:layer2".into(), 9_000_000)],
        )],
    );
    cfg.user_registry = Some(Arc::new(MockRegistry {
        repos: vec!["team-a/app".into(), "corp/secret".into()],
        manifests,
    }));

    cfg.user_usage = Some(Arc::new(LeakyMockUsageProvider {
        spaces: vec![
            StorageSpaceUsage {
                kind: StorageSpaceKind::Bucket,
                id: "team-a".into(),
                name: "team-a".into(),
                dataset: Some(10),
                logical_bytes: Some(1000),
                stored_bytes: None,
                item_count: Some(1),
                truncated: false,
                read_only: false,
                owner: None,
                updated_at_ms: Some(1_700_000_000_000),
            },
            StorageSpaceUsage {
                kind: StorageSpaceKind::Bucket,
                id: "shared".into(),
                name: "shared".into(),
                dataset: Some(11),
                // Provider reports whole bucket (including private/secret.bin)!
                // Authority MUST recompute prefix-filtered usage for team-a!
                logical_bytes: Some(1_000_249),
                stored_bytes: Some(500_000),
                item_count: Some(2),
                truncated: false,
                read_only: false,
                owner: None,
                updated_at_ms: Some(1_700_000_000_000),
            },
            StorageSpaceUsage {
                kind: StorageSpaceKind::Bucket,
                id: "secret-bucket".into(),
                name: "secret-bucket".into(),
                dataset: Some(12),
                logical_bytes: Some(8_888_888),
                stored_bytes: None,
                item_count: Some(99),
                truncated: true,
                read_only: false,
                owner: None,
                updated_at_ms: None,
            },
            StorageSpaceUsage {
                kind: StorageSpaceKind::Share,
                id: "share-a".into(),
                name: "Team A Share".into(),
                dataset: Some(20),
                logical_bytes: Some(400),
                stored_bytes: None,
                item_count: Some(1),
                truncated: false,
                read_only: false,
                owner: None,
                updated_at_ms: Some(1_700_000_000_000),
            },
            StorageSpaceUsage {
                kind: StorageSpaceKind::Share,
                id: "share-secret".into(),
                name: "Executive Secret".into(),
                dataset: Some(21),
                logical_bytes: Some(7_777_777),
                stored_bytes: None,
                item_count: Some(50),
                truncated: true,
                read_only: false,
                owner: None,
                updated_at_ms: None,
            },
            StorageSpaceUsage {
                kind: StorageSpaceKind::Registry,
                id: "team-a/app".into(),
                name: "team-a/app".into(),
                dataset: None,
                logical_bytes: Some(2176),
                stored_bytes: None,
                item_count: Some(1),
                truncated: false,
                read_only: false,
                owner: None,
                updated_at_ms: None,
            },
            StorageSpaceUsage {
                kind: StorageSpaceKind::Registry,
                id: "corp/secret".into(),
                name: "corp/secret".into(),
                dataset: None,
                logical_bytes: Some(9_000_128),
                stored_bytes: None,
                item_count: Some(1),
                truncated: true,
                read_only: false,
                owner: None,
                updated_at_ms: None,
            },
        ],
    }));

    let authority = Authority::new(Arc::new(Memory::default()), cfg)
        .await
        .unwrap();
    let server = authority.clone().serve(addr).await.unwrap();
    let client = reqwest::Client::new();

    // 1. Unauthenticated request must return 401.
    let unauth = client
        .get(format!("{origin}/console/api/user/usage"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    // 2. Scoped team-a user: sees ONLY team-a bucket, prefix-filtered shared bucket, share-a, team-a/app.
    let alice_cookie = saml_login(
        &authority,
        &keypair,
        issuer,
        &acs_url,
        &audience,
        "alice",
        &["team-a"],
    )
    .await;
    let alice_res = client
        .get(format!("{origin}/console/api/user/usage"))
        .header("cookie", format!("gamja_session={alice_cookie}"))
        .send()
        .await
        .unwrap();
    assert_eq!(alice_res.status(), 200);
    let alice_body: Value = alice_res.json().await.unwrap();
    let spaces = alice_body["spaces"].as_array().unwrap();
    let ids: Vec<&str> = spaces.iter().map(|s| s["id"].as_str().unwrap()).collect();
    assert!(ids.contains(&"team-a"));
    assert!(ids.contains(&"shared"));
    assert!(ids.contains(&"share-a"));
    assert!(ids.contains(&"team-a/app"));
    assert!(
        !ids.contains(&"secret-bucket"),
        "unauthorized bucket leaked"
    );
    assert!(!ids.contains(&"share-secret"), "unauthorized share leaked");
    assert!(!ids.contains(&"corp/secret"), "unauthorized repo leaked");

    // Partial-prefix bucket `shared` MUST only count public/doc.txt (250 bytes, 1 item), NOT private/secret.bin!
    let shared_space = spaces.iter().find(|s| s["id"] == "shared").unwrap();
    assert_eq!(shared_space["logical_bytes"], 250);
    assert_eq!(shared_space["item_count"], 1);
    assert!(shared_space["stored_bytes"].is_null());
    assert_eq!(shared_space["read_only"], true);

    // team-a bucket has put permission -> read_only == false; share-a & team-a/app -> read_only == true
    assert_eq!(
        spaces.iter().find(|s| s["id"] == "team-a").unwrap()["read_only"],
        false
    );
    assert_eq!(
        spaces.iter().find(|s| s["id"] == "share-a").unwrap()["read_only"],
        true
    );
    assert_eq!(
        spaces.iter().find(|s| s["id"] == "team-a/app").unwrap()["read_only"],
        true
    );

    // Summary must ONLY sum authorized spaces and MUST NOT inherit truncated=true from unauthorized spaces!
    let summary = &alice_body["summary"];
    assert_eq!(summary["bucket_count"], 2);
    assert_eq!(summary["share_count"], 1);
    assert_eq!(summary["registry_count"], 1);
    assert_eq!(summary["bucket_logical_bytes"], 1250);
    assert_eq!(summary["share_logical_bytes"], 400);
    assert_eq!(summary["registry_logical_bytes"], 2176);
    assert_eq!(summary["total_logical_bytes"], 3826);
    assert!(summary["total_stored_bytes"].is_null());
    assert_eq!(summary["total_items"], 4);
    assert_eq!(summary["truncated"], false);

    // 3. Restricted user with zero grants sees empty list and honest zero totals (stored_bytes still null).
    let bob_cookie = saml_login(
        &authority,
        &keypair,
        issuer,
        &acs_url,
        &audience,
        "bob",
        &["no-access"],
    )
    .await;
    let bob_body: Value = client
        .get(format!("{origin}/console/api/user/usage"))
        .header("cookie", format!("gamja_session={bob_cookie}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(bob_body["spaces"].as_array().unwrap().is_empty());
    assert_eq!(bob_body["summary"]["total_logical_bytes"], 0);
    assert!(bob_body["summary"]["total_stored_bytes"].is_null());
    assert_eq!(bob_body["summary"]["total_items"], 0);
    assert_eq!(bob_body["summary"]["bucket_count"], 0);
    assert_eq!(bob_body["summary"]["share_count"], 0);
    assert_eq!(bob_body["summary"]["registry_count"], 0);
    assert_eq!(bob_body["summary"]["truncated"], false);

    // 4. LocalAdmin sees all 7 spaces.
    let admin = authority
        .local_login(
            "127.0.0.1".parse().unwrap(),
            "admin",
            zeroize::Zeroizing::new("StrongPass!123456".into()),
        )
        .await
        .unwrap();
    let admin_body: Value = client
        .get(format!("{origin}/console/api/user/usage"))
        .header("cookie", format!("gamja_session={}", admin.cookie))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(admin_body["spaces"].as_array().unwrap().len(), 7);
    assert_eq!(admin_body["summary"]["bucket_count"], 3);
    assert_eq!(admin_body["summary"]["share_count"], 2);
    assert_eq!(admin_body["summary"]["registry_count"], 2);
    assert_eq!(admin_body["summary"]["truncated"], true);

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn user_usage_fallback_without_explicit_provider_deduplicates_registry_layers() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    drop(listener);
    let origin = format!("http://{addr}");

    let mut cfg = Config::new(&origin).unwrap();
    cfg.allow_insecure_loopback = true;
    cfg.bootstrap_admin_password = Some(zeroize::Zeroizing::new("StrongPass!123456".into()));
    cfg.console = Some(Arc::new(NullConsole));

    let mut bucket_map = BTreeMap::new();
    bucket_map.insert("empty-bucket".into(), vec![]);
    bucket_map.insert("data".into(), vec![("k1".into(), 100), ("k2".into(), 200)]);
    cfg.user_catalog = Some(Arc::new(MockCatalog {
        buckets: bucket_map,
    }));

    // Two manifests sharing the exact same base layer digest must only count that layer once.
    let mut manifests = BTreeMap::new();
    manifests.insert(
        "team-a/web".into(),
        vec![
            (
                "sha256:m1".into(),
                100,
                vec![("sha256:base".into(), 5000), ("sha256:app1".into(), 1000)],
            ),
            (
                "sha256:m2".into(),
                100,
                vec![("sha256:base".into(), 5000), ("sha256:app2".into(), 2000)],
            ),
        ],
    );
    cfg.user_registry = Some(Arc::new(MockRegistry {
        repos: vec!["team-a/web".into()],
        manifests,
    }));

    let authority = Authority::new(Arc::new(Memory::default()), cfg)
        .await
        .unwrap();
    let server = authority.clone().serve(addr).await.unwrap();
    let admin = authority
        .local_login(
            "127.0.0.1".parse().unwrap(),
            "admin",
            zeroize::Zeroizing::new("StrongPass!123456".into()),
        )
        .await
        .unwrap();
    let body: Value = reqwest::Client::new()
        .get(format!("{origin}/console/api/user/usage"))
        .header("cookie", format!("gamja_session={}", admin.cookie))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let spaces = body["spaces"].as_array().unwrap();
    let empty = spaces.iter().find(|s| s["id"] == "empty-bucket").unwrap();
    assert_eq!(empty["logical_bytes"], 0);
    assert_eq!(empty["item_count"], 0);
    assert_eq!(empty["truncated"], false);

    let reg = spaces.iter().find(|s| s["id"] == "team-a/web").unwrap();
    // 100 + 100 (manifests) + 5000 (shared base once) + 1000 + 2000 = 8200
    assert_eq!(reg["logical_bytes"], 8200);
    assert_eq!(reg["item_count"], 2);
    assert_eq!(reg["truncated"], false);
    assert_eq!(body["summary"]["total_logical_bytes"], 8500);
    assert!(body["summary"]["total_stored_bytes"].is_null());

    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn iam_policy_question_mark_wildcard_does_not_leak_whole_bucket_bytes() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use bytes::Bytes;
    use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
    use http_body_util::Full;
    use hyper::{Request, Response, body::Incoming, service::service_fn};
    use hyper_util::rt::TokioIo;
    use serde_json::json;

    let idp_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", idp_listener.local_addr().unwrap());
    let key = SigningKey::from_bytes(&[29; 32]);
    let jwks = json!({
        "keys": [{
            "kty": "OKP",
            "crv": "Ed25519",
            "kid": "k1",
            "alg": "EdDSA",
            "use": "sig",
            "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())
        }]
    });
    let nonce_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let idp_issuer = issuer.clone();
    let idp_nonce = nonce_slot.clone();
    let idp_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = idp_listener.accept().await else {
                break;
            };
            let (issuer, jwks, nonce_slot, key) = (
                idp_issuer.clone(),
                jwks.clone(),
                idp_nonce.clone(),
                key.clone(),
            );
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let (issuer, jwks, nonce_slot, key) = (
                        issuer.clone(),
                        jwks.clone(),
                        nonce_slot.clone(),
                        key.clone(),
                    );
                    async move {
                        let body = match request.uri().path() {
                            "/.well-known/openid-configuration" => json!({
                                "issuer": issuer,
                                "authorization_endpoint": format!("{issuer}/authorize"),
                                "token_endpoint": format!("{issuer}/token"),
                                "jwks_uri": format!("{issuer}/jwks"),
                                "code_challenge_methods_supported": ["S256"]
                            }),
                            "/jwks" => jwks,
                            "/token" => {
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .unwrap()
                                    .as_secs();
                                let nonce = nonce_slot.lock().unwrap().take().unwrap_or_default();
                                let claims = json!({
                                    "iss": issuer,
                                    "sub": "charlie",
                                    "aud": "console",
                                    "iat": now - 1,
                                    "exp": now + 600,
                                    "nonce": nonce,
                                    "groups": ["one-char"]
                                });
                                let der = key.to_pkcs8_der().unwrap();
                                let mut header =
                                    jsonwebtoken::Header::new(auth::oidc::JwtAlgorithm::EdDSA);
                                header.kid = Some("k1".into());
                                let token = jsonwebtoken::encode(
                                    &header,
                                    &claims,
                                    &jsonwebtoken::EncodingKey::from_ed_der(der.as_bytes()),
                                )
                                .unwrap();
                                json!({"id_token": token})
                            }
                            _ => json!({}),
                        };
                        Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::from(
                            body.to_string(),
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    drop(listener);
    let origin = format!("http://{addr}");

    // Non-RBAC IAM mapping granting ONLY 1-char keys (`arn:aws:s3:::shared/?`).
    let mut cfg = Config::new(&origin).unwrap();
    cfg.allow_insecure_loopback = true;
    cfg.bootstrap_admin_password = Some(zeroize::Zeroizing::new("StrongPass!123456".into()));
    cfg.console = Some(Arc::new(NullConsole));
    let mut oidc = auth::OidcConfig::new(&issuer, "console");
    oidc.allowed_algorithms = vec![auth::oidc::JwtAlgorithm::EdDSA];
    cfg.oidc = Some(oidc);
    cfg.initial_mappings = vec![auth::Mapping {
        role_arn: "arn:aws:iam::123456789012:role/one-char".into(),
        issuer: issuer.clone(),
        subjects_any: Vec::new(),
        groups_any: vec!["one-char".into()],
        roles_any: Vec::new(),
        allow_any_authenticated: false,
        console_admin: false,
        enabled: true,
        policy_json: r#"{
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::shared"},
                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::shared/?"}
            ]
        }"#
        .into(),
        trusted_principals: Vec::new(),
        external_id: None,
    }];

    let mut bucket_map = BTreeMap::new();
    bucket_map.insert(
        "shared".into(),
        vec![("a".into(), 111), ("secret-long-key.bin".into(), 9_999_999)],
    );
    cfg.user_catalog = Some(Arc::new(MockCatalog {
        buckets: bucket_map,
    }));
    cfg.user_usage = Some(Arc::new(LeakyMockUsageProvider {
        spaces: vec![StorageSpaceUsage {
            kind: StorageSpaceKind::Bucket,
            id: "shared".into(),
            name: "shared".into(),
            dataset: Some(50),
            logical_bytes: Some(10_000_110),
            stored_bytes: Some(5_000_000),
            item_count: Some(2),
            truncated: false,
            read_only: false,
            owner: None,
            updated_at_ms: Some(1_700_000_000_000),
        }],
    }));

    let authority = Authority::new(Arc::new(Memory::default()), cfg)
        .await
        .unwrap();
    let server = authority.clone().serve(addr).await.unwrap();

    let start = authority.oidc_start().await.unwrap();
    let auth_url = url::Url::parse(&start.authorization_url).unwrap();
    let state = auth_url
        .query_pairs()
        .find(|(k, _)| k == "state")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    let nonce = auth_url
        .query_pairs()
        .find(|(k, _)| k == "nonce")
        .map(|(_, v)| v.into_owned())
        .unwrap();
    *nonce_slot.lock().unwrap() = Some(nonce);
    let session = authority
        .oidc_callback(&state, "code-1", &start.pending_cookie)
        .await
        .unwrap();

    let body: Value = reqwest::Client::new()
        .get(format!("{origin}/console/api/user/usage"))
        .header("cookie", format!("gamja_session={}", session.cookie))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let spaces = body["spaces"].as_array().unwrap();
    assert_eq!(spaces.len(), 1);
    assert_eq!(spaces[0]["id"], "shared");
    // Must ONLY count 1-char key "a" (111 bytes, 1 item), NEVER "secret-long-key.bin"!
    assert_eq!(spaces[0]["logical_bytes"], 111);
    assert_eq!(spaces[0]["item_count"], 1);
    assert!(spaces[0]["stored_bytes"].is_null());
    assert_eq!(body["summary"]["total_logical_bytes"], 111);

    idp_task.abort();
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn fallback_filters_before_capping_and_marks_truncated_when_authorized_exceeds_cap() {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let keypair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    let cert_pem = build_p256_cert_pem(keypair.public_key().as_ref());

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr: SocketAddr = listener.local_addr().unwrap();
    drop(listener);
    let origin = format!("http://{addr}");
    let acs_url = format!("{origin}/auth/saml/acs");
    let issuer = "https://idp.example.test/saml";
    let audience = format!("{origin}/auth/saml/metadata");

    let mut cfg = Config::new(&origin).unwrap();
    cfg.allow_insecure_loopback = true;
    cfg.bootstrap_admin_password = Some(zeroize::Zeroizing::new("StrongPass!123456".into()));
    cfg.console = Some(Arc::new(NullConsole));
    cfg.saml = Some(SamlConfig {
        entity_id: issuer.into(),
        sso_url: "https://idp.example.test/sso".into(),
        idp_certificate_pem: cert_pem,
        sp_entity_id: Some(audience.clone()),
        groups_attribute: "groups".into(),
        roles_attribute: "roles".into(),
        email_attribute: "email".into(),
        name_attribute: "displayName".into(),
        clock_skew_secs: 60,
        label: Some("Cap Test".into()),
    });
    cfg.rbac = Some(Arc::new(
        auth::rbac::Policy::new(auth::rbac::Settings {
            scopes: vec!["groups".into()],
            default_role: None,
            policy_csv: "\
                p, role:tail, buckets, get, z-tail-bucket, allow\n\
                p, role:tail, objects, get, z-tail-bucket/*, allow\n\
                g, groups:tail, role:tail\n"
                .into(),
        })
        .unwrap(),
    ));

    // Put 135 unauthorized buckets lexicographically BEFORE `z-tail-bucket`.
    let mut bucket_map = BTreeMap::new();
    for i in 0..135 {
        bucket_map.insert(format!("a-hidden-{i:03}"), vec![("x".into(), 10)]);
    }
    bucket_map.insert("z-tail-bucket".into(), vec![("ok.txt".into(), 777)]);
    cfg.user_catalog = Some(Arc::new(MockCatalog {
        buckets: bucket_map,
    }));

    let authority = Authority::new(Arc::new(Memory::default()), cfg)
        .await
        .unwrap();
    let server = authority.clone().serve(addr).await.unwrap();
    let client = reqwest::Client::new();

    // Scoped user must still see `z-tail-bucket` (past index 127!) and truncated == false.
    let tail_cookie = saml_login(
        &authority,
        &keypair,
        issuer,
        &acs_url,
        &audience,
        "dave",
        &["tail"],
    )
    .await;
    let tail_body: Value = client
        .get(format!("{origin}/console/api/user/usage"))
        .header("cookie", format!("gamja_session={tail_cookie}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let tail_spaces = tail_body["spaces"].as_array().unwrap();
    assert_eq!(tail_spaces.len(), 1);
    assert_eq!(tail_spaces[0]["id"], "z-tail-bucket");
    assert_eq!(tail_spaces[0]["logical_bytes"], 777);
    assert_eq!(tail_body["summary"]["truncated"], false);

    // LocalAdmin authorized for all 136 buckets must be capped at 128 AND report truncated == true.
    let admin = authority
        .local_login(
            "127.0.0.1".parse().unwrap(),
            "admin",
            zeroize::Zeroizing::new("StrongPass!123456".into()),
        )
        .await
        .unwrap();
    let admin_body: Value = client
        .get(format!("{origin}/console/api/user/usage"))
        .header("cookie", format!("gamja_session={}", admin.cookie))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(admin_body["spaces"].as_array().unwrap().len(), 128);
    assert_eq!(admin_body["summary"]["truncated"], true);

    server.shutdown().await.unwrap();
}
