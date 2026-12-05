use super::{
    backend::{AuthConfigFuture, AuthSecretCache},
    *,
};
use crate::shared::{error_mapper::ConsoleErrorMapper, tests::TestStateStore};
use http::StatusCode;

/// Test-only in-memory External Auth persistence strategy.
pub struct InMemoryAuthConfigBackend {
    state: parking_lot::Mutex<ExternalAuthRuntimeConfig>,
}

impl InMemoryAuthConfigBackend {
    pub fn new(initial: ExternalAuthConfig) -> Self {
        Self::with_runtime(ExternalAuthRuntimeConfig {
            config: initial,
            oidc_client_secret: None,
            scim_static_bearer_token: None,
        })
    }

    pub fn with_runtime(initial: ExternalAuthRuntimeConfig) -> Self {
        Self {
            state: parking_lot::Mutex::new(initial),
        }
    }

    pub fn set_runtime(&self, next: ExternalAuthRuntimeConfig) {
        *self.state.lock() = next;
    }
}

impl AuthConfigBackend for InMemoryAuthConfigBackend {
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        let cfg = self.state.lock().masked();
        Box::pin(async move { Ok(cfg) })
    }

    fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig> {
        let runtime = self.state.lock().clone();
        Box::pin(async move { Ok(runtime) })
    }

    fn upsert_config(
        &self,
        req: ExternalAuthUpsertReq,
        effective_secret: Option<Zeroizing<String>>,
    ) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        let mut guard = self.state.lock();
        let masked_secret = effective_secret.as_deref().map(|s| mask_secret(s));
        let cfg = ExternalAuthConfig {
            oidc: OidcExternalAuthConfig {
                enabled: req.oidc.enabled,
                preset: req.oidc.preset,
                issuer_url: req.oidc.issuer_url.trim().to_owned(),
                client_id: req.oidc.client_id.trim().to_owned(),
                client_secret_masked: masked_secret,
                admin_claim: req.oidc.admin_claim.trim().to_owned(),
                admin_value: req.oidc.admin_value.trim().to_owned(),
            },
            saml: SamlExternalAuthConfig {
                enabled: req.saml.enabled,
                idp_metadata_url: trim_opt(req.saml.idp_metadata_url.as_deref()),
                idp_metadata_xml: trim_opt(req.saml.idp_metadata_xml.as_deref()),
                sp_entity_id: trim_opt(req.saml.sp_entity_id.as_deref()),
                acs_url: None,
            },
            scim: ScimExternalAuthConfig {
                enabled: req.scim.enabled,
                token_masked: guard.config.scim.token_masked.clone(),
                scim_endpoint: None,
            },
            workload_oidc_issuers: req
                .workload_oidc_issuers
                .iter()
                .map(contracts::ops::WorkloadOidcIssuerConfig::normalized)
                .collect(),
            updated_at_ms: crate::shared::now_ms(),
        };
        guard.config = cfg.clone();
        guard.oidc_client_secret = effective_secret
            .as_deref()
            .map(|s| SecretString::new(s.as_str()));
        Box::pin(async move { Ok(cfg) })
    }

    fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp> {
        use std::fmt::Write as _;
        let res = (|| {
            let mut raw = Zeroizing::new([0u8; 32]);
            getrandom::fill(raw.as_mut()).map_err(Error::backend)?;
            let mut tok = Zeroizing::new(String::with_capacity(69));
            tok.push_str("scim_");
            for b in raw.iter() {
                let _ = write!(&mut *tok, "{b:02x}");
            }
            let masked = mask_secret(&tok);
            let mut guard = self.state.lock();
            guard.config.scim.token_masked = Some(masked.clone());
            guard.scim_static_bearer_token = Some(SecretString::new(tok.as_str()));
            guard.config.updated_at_ms = crate::shared::now_ms();
            Ok(ScimRotateTokenResp {
                token: tok.as_str().to_owned(),
                token_masked: masked,
            })
        })();
        Box::pin(async move { res })
    }
}

fn trim_opt(val: Option<&str>) -> Option<String> {
    val.map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

#[tokio::test]
async fn workload_oidc_config_seeds_hot_reloads_and_preserves_across_scim_rotate() -> Result<()> {
    let mut cfg = auth::Config::new("https://console.example.test")?;
    cfg.providers.workload_oidc = vec![WorkloadOidcConfig::new(
        "k8s-initial",
        "https://k8s-init.example.test",
        vec!["gamja-sts".into()],
    )];
    let auth = Authority::new(Arc::new(TestStateStore::mem()), cfg).await?;
    let origin = "https://console.example.test".to_owned();
    let initial = build_config_from_authority(&auth.active_external_auth(), &origin);
    let svc = ConsoleAuthService::with_backend(
        auth.clone(),
        Arc::new(InMemoryAuthConfigBackend::new(initial)),
        origin,
        false,
    );
    let bad: ExternalAuthUpsertReq = serde_json::from_str(r#"{"workload_oidc_issuers":[{"name":"bad-http","issuer_url":"http://127.0.0.1:8088","audiences":["gamja-sts"],"allowed_algorithms":[],"enabled":true}]}"#).unwrap();
    assert!(
        svc.get_config().await?.workload_oidc_issuers[0].name == "k8s-initial"
            && svc.upsert_config(bad).await.is_err()
            && auth.active_external_auth().workload_oidc[0].name == "k8s-initial"
    );

    let ok_req: ExternalAuthUpsertReq = serde_json::from_str(r#"{"workload_oidc_issuers":[{"name":" k8s-prod ","issuer_url":" https://kubernetes.default.svc.cluster.local ","audiences":[" gamja-sts "],"allowed_algorithms":["RS256","ES256"],"jwks_uri_override":" https://10.96.0.1:443/openid/v1/jwks ","enabled":true},{"name":"k8s-staging","issuer_url":"https://oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E","audiences":[],"allowed_algorithms":["EdDSA"],"jwks_uri_override":"   ","enabled":false}]}"#).unwrap();
    let saved = svc.upsert_config(ok_req).await?;
    let _ = svc.rotate_scim_token().await?;
    assert!(
        saved.workload_oidc_issuers.len() == 2
            && saved.workload_oidc_issuers[0].name == "k8s-prod"
            && saved.workload_oidc_issuers[0].jwks_uri_override.as_deref()
                == Some("https://10.96.0.1:443/openid/v1/jwks")
            && saved.workload_oidc_issuers[1].jwks_uri_override.is_none()
            && !auth.active_external_auth().workload_oidc[1].enabled
            && auth.active_external_auth().workload_oidc.len() == 2
            && svc.get_config().await?.workload_oidc_issuers.len() == 2
    );
    let cleared = svc.upsert_config(ExternalAuthUpsertReq::default()).await?;
    assert!(
        cleared.workload_oidc_issuers.is_empty()
            && auth.active_external_auth().workload_oidc.is_empty()
            && svc.get_config().await?.workload_oidc_issuers.is_empty()
    );
    Ok(())
}

#[tokio::test]
async fn external_auth_without_controller_fails_closed_with_503() -> Result<()> {
    let cfg = auth::Config::new("https://console.example.test")?;
    let auth = Authority::new(Arc::new(TestStateStore::mem()), cfg).await?;
    let svc = ConsoleAuthService::new(auth, None, "https://console.example.test".into(), false);
    let is_503 =
        |e: Error| ConsoleErrorMapper::to_response(&e).status() == StatusCode::SERVICE_UNAVAILABLE;
    assert!(is_503(svc.get_config().await.unwrap_err()));
    assert!(is_503(
        svc.upsert_config(ExternalAuthUpsertReq::default())
            .await
            .unwrap_err()
    ));
    assert!(is_503(svc.rotate_scim_token().await.unwrap_err()));
    Ok(())
}

#[test]
fn auth_secret_cache_stores_updates_and_clears_both_secrets_independently() {
    let cache = AuthSecretCache::new(
        Some(Zeroizing::new("oidc-1".into())),
        Some(Zeroizing::new("scim-1".into())),
    );
    assert_eq!(
        cache.oidc_secret().as_deref().map(String::as_str),
        Some("oidc-1")
    );
    assert_eq!(
        cache.scim_token().as_deref().map(String::as_str),
        Some("scim-1")
    );

    cache.set_oidc_secret(Some(Zeroizing::new("oidc-2".into())));
    assert_eq!(
        cache.oidc_secret().as_deref().map(String::as_str),
        Some("oidc-2")
    );
    assert_eq!(
        cache.scim_token().as_deref().map(String::as_str),
        Some("scim-1")
    );

    cache.set_oidc_secret(None);
    assert!(cache.oidc_secret().is_none());
    assert_eq!(
        cache.scim_token().as_deref().map(String::as_str),
        Some("scim-1")
    );

    cache.set_scim_token(None);
    assert!(cache.scim_token().is_none());
}

const TEST_SAML_CERT_B64: &str = "MIIC5jCCAc6gAwIBAgIUCntG2JQrVu62BmHaufSz13RgYtIwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UEAwwIbW9jay1pZHAwHhcNMjYxMTI3MTcxOTAzWhcNMjcxMTI3MTcxOTAzWjATMREwDwYDVQQDDAhtb2NrLWlkcDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBANIHwL5pXVLjMrz4GxAz8ty1sstuXF1HQb5Cbm3pCLUA41ztLhIz78ZcsjZhfzWnaawQhTFmKSQYk1ts84F+lc0TRuiXyTSQtr8xpSKlNWFEgrrpQJLu0/S3lxZkbAVUEcJd9PYRNeD83zsGYGw7p9BQ/INFFE0RUFmMYcA+4FZ4jK9LsKUmN17RadSFL1hhK5cH+zII9LMXFmLKLUMVR9OZNwBpCTC3UbK7o7AYz13etU1/Bkl+CGCDqEAPuRtwIsi6OZrCf4gR9amtzLLaVUPTzN/vR39bD9nFzFH+X7A8IrR9kFTJRK/zEDq0S11DFKeefeYFuzKwrBClWB/J1lkCAwEAAaMyMDAwHQYDVR0OBBYEFDEfON5PLk+a9Md8J/Ayey9/lqMSMA8GA1UdEwEB/wQFMAMBAf8wDQYJKoZIhvcNAQELBQADggEBAIF7cc5R+x9kqnH8XrDK9exg7ZVE/MHIHPX/jPJYOQPQipMwC1vHakqk2pjMBTJRwBOt4rpBuSB4vETDjNL1p55HYBXQfCcF88hj+EwfLIn7V6HlB2jBYw3OuxsLfOpKC2oErG4z8YaNp5rbm/+PAfEV/b7HNn+3EFN9SfLDOByqUJ67lHHby6VuLzug7JxIEbzSUloKdOlUvaPTl67KfvycvcdJHKrY25KMfJPIxmWC/PlZUM+wMqQ+uxukrEquNQmfFuQtuvp6TqNWPgbw0qbr8PX3G29w3zCZ6o7WnQ+eQQPCoOeg9P1rJfKn/eylfAJ0kuaMrVeLXLdu1nafS5M=";

fn sample_saml_xml() -> String {
    format!(
        r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.test/saml"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><KeyDescriptor use="signing"><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><X509Data><X509Certificate>{TEST_SAML_CERT_B64}</X509Certificate></X509Data></KeyInfo></KeyDescriptor><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.test/sso"/></IDPSSODescriptor></EntityDescriptor>"#
    )
}

#[tokio::test]
async fn boot_sync_restores_oidc_saml_scim_and_secrets_after_console_restart() -> Result<()> {
    let origin = "https://console.example.test".to_owned();
    let backend = Arc::new(InMemoryAuthConfigBackend::new(ExternalAuthConfig::default()));

    // Console #1 saves OIDC (with client_secret), SAML, SCIM, Workload OIDC, and rotates SCIM token.
    let auth1 =
        Authority::new(Arc::new(TestStateStore::mem()), auth::Config::new(&origin)?).await?;
    let svc1 = ConsoleAuthService::with_backend(auth1, backend.clone(), origin.clone(), false);
    let req = ExternalAuthUpsertReq {
        oidc: contracts::ops::OidcExternalAuthUpsertReq {
            enabled: true,
            preset: OidcPreset::Okta,
            issuer_url: "https://idp.example.test".into(),
            client_id: "console-app".into(),
            client_secret: Some(SecretString::new("oidc-boot-secret-7777")),
            admin_claim: "groups".into(),
            admin_value: "cluster-admins".into(),
        },
        saml: contracts::ops::SamlExternalAuthUpsertReq {
            enabled: true,
            idp_metadata_url: None,
            idp_metadata_xml: Some(sample_saml_xml()),
            sp_entity_id: Some("urn:gamja:console".into()),
        },
        scim: contracts::ops::ScimExternalAuthUpsertReq { enabled: true },
        workload_oidc_issuers: vec![contracts::ops::WorkloadOidcIssuerConfig {
            name: "k8s".into(),
            issuer_url: "https://k8s.example.test".into(),
            audiences: vec!["gamja-sts".into()],
            allowed_algorithms: vec!["RS256".into()],
            jwks_uri_override: None,
            enabled: true,
        }],
    };
    let _ = svc1.upsert_config(req.clone()).await?;
    let rotated = svc1.rotate_scim_token().await?;

    // Console #2 boots fresh with empty Authority pointing at the same Controller backend.
    let auth2 =
        Authority::new(Arc::new(TestStateStore::mem()), auth::Config::new(&origin)?).await?;
    assert!(
        auth2.active_external_auth().oidc.is_none()
            && auth2.active_external_auth().saml.is_none()
            && !auth2.active_external_auth().scim.enabled
    );
    let svc2 =
        ConsoleAuthService::with_backend(auth2.clone(), backend.clone(), origin.clone(), false);
    assert!(svc2.sync_from_backend().await?);
    assert!(!svc2.sync_from_backend().await?);

    let restored = auth2.active_external_auth();
    assert_eq!(
        restored
            .oidc
            .as_ref()
            .and_then(|o| o.client_secret.as_deref())
            .map(String::as_str),
        Some("oidc-boot-secret-7777")
    );
    assert_eq!(
        restored
            .saml
            .as_ref()
            .and_then(|s| s.core.sp_entity_id.as_deref()),
        Some("urn:gamja:console")
    );
    assert!(restored.scim.enabled);
    assert_eq!(
        restored
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some(rotated.token.as_str())
    );
    assert_eq!(
        restored.admin_claim,
        Some(("groups".into(), "cluster-admins".into()))
    );
    assert_eq!(restored.workload_oidc.len(), 1);

    // Follow-up edit on restarted Console with client_secret: None must preserve both secrets.
    let mut follow_up = req;
    follow_up.oidc.client_secret = None;
    follow_up.oidc.admin_value = "platform-admins".into();
    let saved = svc2.upsert_config(follow_up).await?;
    let saved_json = serde_json::to_string(&saved).unwrap();
    assert!(
        saved.oidc.client_secret_masked.as_deref() == Some("****7777")
            && !saved_json.contains("oidc-boot-secret-7777")
            && !saved_json.contains(&rotated.token)
    );
    let after_edit = auth2.active_external_auth();
    assert_eq!(
        after_edit
            .oidc
            .as_ref()
            .and_then(|o| o.client_secret.as_deref())
            .map(String::as_str),
        Some("oidc-boot-secret-7777")
    );
    assert_eq!(
        after_edit
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some(rotated.token.as_str())
    );
    Ok(())
}

struct FlakySyncBackend {
    inner: InMemoryAuthConfigBackend,
    fail_runtime: std::sync::atomic::AtomicBool,
}

impl AuthConfigBackend for FlakySyncBackend {
    fn get_config(&self) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        self.inner.get_config()
    }

    fn get_runtime_config(&self) -> AuthConfigFuture<'_, ExternalAuthRuntimeConfig> {
        if self.fail_runtime.load(std::sync::atomic::Ordering::Acquire) {
            Box::pin(async {
                Err(Error::ResourceExhausted(
                    "transient controller outage".into(),
                ))
            })
        } else {
            self.inner.get_runtime_config()
        }
    }

    fn upsert_config(
        &self,
        req: ExternalAuthUpsertReq,
        effective_secret: Option<Zeroizing<String>>,
    ) -> AuthConfigFuture<'_, ExternalAuthConfig> {
        self.inner.upsert_config(req, effective_secret)
    }

    fn rotate_scim_token(&self) -> AuthConfigFuture<'_, ScimRotateTokenResp> {
        self.inner.rotate_scim_token()
    }
}

#[tokio::test]
async fn periodic_sync_loop_tracks_changes_preserves_state_on_outage_and_shuts_down() -> Result<()>
{
    use std::sync::atomic::{AtomicBool, Ordering};

    let origin = "https://console.example.test".to_owned();
    let backend = Arc::new(FlakySyncBackend {
        inner: InMemoryAuthConfigBackend::new(ExternalAuthConfig::default()),
        fail_runtime: AtomicBool::new(false),
    });
    let auth = Authority::new(Arc::new(TestStateStore::mem()), auth::Config::new(&origin)?).await?;
    let svc = Arc::new(ConsoleAuthService::with_backend(
        auth.clone(),
        backend.clone(),
        origin,
        false,
    ));
    let sync_handle = svc.spawn_sync_loop(Duration::from_millis(20));

    // Remote replica enables SCIM and rotates token.
    backend.inner.set_runtime(ExternalAuthRuntimeConfig {
        config: ExternalAuthConfig {
            scim: ScimExternalAuthConfig {
                enabled: true,
                token_masked: Some("****1111".into()),
                scim_endpoint: None,
            },
            updated_at_ms: 100,
            ..Default::default()
        },
        oidc_client_secret: None,
        scim_static_bearer_token: Some(SecretString::new("scim_replica_token_00001111")),
    });

    let mut synced = false;
    for _ in 0..40 {
        if auth
            .active_external_auth()
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str)
            == Some("scim_replica_token_00001111")
        {
            synced = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(synced, "periodic sync loop should load initial SCIM token");

    // Simulate transient Controller outage: last-known-good state must remain intact.
    backend.fail_runtime.store(true, Ordering::Release);
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        auth.active_external_auth()
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str),
        Some("scim_replica_token_00001111")
    );

    // Controller recovers with rotated SCIM token: loop must converge.
    backend.inner.set_runtime(ExternalAuthRuntimeConfig {
        config: ExternalAuthConfig {
            scim: ScimExternalAuthConfig {
                enabled: true,
                token_masked: Some("****2222".into()),
                scim_endpoint: None,
            },
            updated_at_ms: 200,
            ..Default::default()
        },
        oidc_client_secret: None,
        scim_static_bearer_token: Some(SecretString::new("scim_replica_token_00002222")),
    });
    backend.fail_runtime.store(false, Ordering::Release);

    let mut rotated = false;
    for _ in 0..40 {
        if auth
            .active_external_auth()
            .scim
            .static_bearer_token
            .as_deref()
            .map(String::as_str)
            == Some("scim_replica_token_00002222")
        {
            rotated = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(rotated, "periodic sync loop should propagate SCIM rotation");

    sync_handle.shutdown().await;
    Ok(())
}

#[tokio::test]
async fn saml_metadata_url_fetch_fails_closed_without_mutating_state() -> Result<()> {
    // Reserve and immediately release a loopback port so connection fails fast with ECONNREFUSED.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = listener.local_addr()?;
    drop(listener);

    let origin = "http://127.0.0.1:8080".to_owned();
    let mut cfg = auth::Config::new(&origin)?;
    cfg.network.allow_insecure_loopback = true;
    let auth = Authority::new(Arc::new(TestStateStore::mem()), cfg).await?;
    let backend = Arc::new(InMemoryAuthConfigBackend::new(ExternalAuthConfig::default()));
    let svc = ConsoleAuthService::with_backend(auth.clone(), backend.clone(), origin, true);

    let req = ExternalAuthUpsertReq {
        saml: contracts::ops::SamlExternalAuthUpsertReq {
            enabled: true,
            idp_metadata_url: Some(format!("http://{dead_addr}/saml/metadata.xml")),
            idp_metadata_xml: None,
            sp_entity_id: Some("urn:gamja:sp".into()),
        },
        ..Default::default()
    };
    let err = svc.upsert_config(req).await.unwrap_err();
    assert!(
        !matches!(err, Error::InvalidArgument(_)) || err.to_string().contains("metadata"),
        "unexpected error: {err:?}"
    );
    assert!(auth.active_external_auth().saml.is_none());
    assert!(!backend.get_config().await?.saml.enabled);

    // Also test SSRF/disallowed URL when allow_insecure_loopback is false.
    let strict_origin = "https://console.example.test".to_owned();
    let strict_auth = Authority::new(
        Arc::new(TestStateStore::mem()),
        auth::Config::new(&strict_origin)?,
    )
    .await?;
    let strict_svc =
        ConsoleAuthService::with_backend(strict_auth, backend.clone(), strict_origin, false);
    let bad_url_req = ExternalAuthUpsertReq {
        saml: contracts::ops::SamlExternalAuthUpsertReq {
            enabled: true,
            idp_metadata_url: Some("http://127.0.0.1:9443/metadata.xml".into()),
            idp_metadata_xml: None,
            sp_entity_id: None,
        },
        ..Default::default()
    };
    assert!(matches!(
        strict_svc.upsert_config(bad_url_req).await,
        Err(Error::InvalidArgument(_))
    ));
    assert!(!backend.get_config().await?.saml.enabled);
    Ok(())
}
