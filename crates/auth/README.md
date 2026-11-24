# Authentication authority

`auth` is an embedded authority backed by `contracts::StateStore`. Native mode passes the raw pool's protocol store, so this crate creates no files or independent user database. The console serves ordinary user and administrator routes at the same address. [OIDC RBAC](RBAC.md) controls claim-to-role bindings, resource actions and viewer ranges. A separate service can implement the same store and S3 provider interfaces later; no separate remote metadata daemon is required.

The default grant is **deny**. Configure an external OIDC issuer and explicit claim-to-resource mappings. There is exactly one optional local account named `admin` for console/API recovery. It has no S3 credential or NFS identity. There is no local users/groups/roles directory or generic IAM CRUD.

## Embedding

```rust,ignore
let mut config = auth::Config::new("https://storage.example.com")?;
config.oidc = Some(auth::OidcConfig::new("https://idp.example.com", "storage-console"));
// Explicitly provision mappings and optionally take a bootstrap password from an environment variable.
// Keep that variable out of command arguments and logs.
config.bootstrap_admin_password = bootstrap_password.map(zeroize::Zeroizing::new);
config.memory_reserve = Some(Arc::new(move |bytes| {
    Ok(Box::new(raw_store.reserve_memory(bytes)?) as Box<dyn Send>)
}));
let authority = auth::Authority::new(protocol_records, config).await?;
let listener = authority.clone().serve("127.0.0.1:9400".parse()?).await?;
```

Bridge `lookup(access_key)` and `authorize(access_key, session_token, action, resource)` to `s3::CredentialProvider`. `SigningCredential` fields match that interface. Authorization requires both a valid SigV4 signature in S3 and this provider's current token/expiry/revocation/resource policy checks. The principal hashes length-delimited issuer, subject and selected role ARN, so renewing credentials preserves multipart ownership.

`Authority::new` creates a random persisted HMAC master key and atomically initializes counts if the role is empty. It refuses missing/corrupt keys in an existing role. Never copy only some records between pools. Initial mappings and bootstrap password are **create-if-missing**; a restart does not overwrite mappings, reset the admin password, or reenable a disabled admin. Preserve the entire raw role across planned handoff. No upstream JWT, access token or refresh token is retained in issued records or sessions.

## HTTP API

All management responses and credentials use `Cache-Control: no-store`. There is no CORS policy; embedders can attach the optional authenticated static console. Local POST login and all cookie-authenticated POST requests require the exact configured `Origin`. Management changes also require `X-CSRF-Token` from the session response. Cookies are HttpOnly, host-only and `Secure` on HTTPS; console cookies are `SameSite=Strict`, while the five-minute browser-bound OIDC pending cookie is `Lax` for the cross-site callback. Session API responses contain secrets and must not be logged.

| Method | Path | Operation |
| --- | --- | --- |
| GET | `/auth/rbac` | Read configured RBAC policy with `rbac/get/policy` permission |
| GET | `/auth/status` | Configuration/admin enabled status, without secrets |
| GET | `/auth/session` | Validate any allowed user session; return current admin permission, roles, CSRF and expiry |
| GET | `/auth/oidc/start` | Redirect with state, nonce and PKCE S256; set pending cookie |
| GET | `/auth/oidc/callback` | One-use state and browser binding, code exchange, nonce validation; issue console session |
| POST | `/auth/local/login` | JSON `{ "username": "admin", "password": "..." }` |
| POST | `/auth/logout` | Revoke session and clear cookie |
| POST | `/auth/admin/disable` | JSON `{ "disabled": true }`; an external console admin can reenable it |
| POST | `/auth/mapping` | Upsert one explicit `Mapping` (serde field names match Rust fields) |
| POST | `/auth/revoke` | JSON `{ "access_key_id": "GJAS..." }` |
| POST | `/` or `/sts` | STS Query `AssumeRoleWithWebIdentity`, XML success/error |

Mapping subjects/groups/roles come only from the verified JWT, with 64 values of at most 128 bytes per group/role claim. `allow_any_authenticated` defaults to false; an empty selector does not grant access. Each mapping is tied to the configured issuer and exact role ARN. `console_admin` is an explicit management grant when OIDC RBAC is not configured. With RBAC enabled, the configured claim/role permissions replace that console grant. See [OIDC RBAC](RBAC.md) for resource ranges and policy examples. The resource policy supports only `Version`, `Statement`, `Sid`, `Effect`, `Action`, `Resource`, Allow/Deny, wildcard strings and S3 ARN resources. Deny overrides Allow. Conditions, principals, NotAction/NotResource and other IAM features are rejected, never silently interpreted.

STS accepts only Action, Version, RoleArn, RoleSessionName, WebIdentityToken and optional DurationSeconds. Version is `2011-06-15`. Unsupported parameters (including session policies) fail rather than ignoring a requested restriction. Duration is 900–3600 seconds and cannot exceed the configured maximum. Returned expiry is additionally capped by the source JWT's expiry, a deliberately stricter behavior than AWS. No AWS calls, AWS trust policy evaluation, arbitrary federation audiences, ProviderId, refresh, AssumeRole chaining or full IAM semantics are implemented. The returned access key, derived secret **and distinct session token** are required for subsequent SigV4. The external JWT is never used as a SigV4 secret. Revocation, mapping changes and expiry are checked on each provider call.

## Security and memory boundaries

- HTTP/1 has at most 32 connections, 8 in-flight HTTP bodies, 8 authority operations, 16KiB parser buffers, 32 headers, 64KiB bodies and a ten-second connection deadline. Busy admission fails instead of growing an unbounded work queue. No keep-alive is retained.
- Local Argon2id v19 uses 19,456KiB, two passes, one lane, 16-byte random salt and 32-byte output. Stored PHC algorithm/version/parameters/salt/output are bounded before verification. Exactly one worker can run; the optional raw-store memory lease and semaphore permit live **inside the actual blocking job**, even if the HTTP future is canceled. This uses temporary memory and does not establish an idle RSS bound.
- Admin attempts are limited to five per IP per minute in a 1,024-entry LRU. Proxied requests use the socket peer, not spoofable X-Forwarded-For, so a proxy shares one rate bucket. Do not deploy the recovery login to an unrestricted network. Username `admin` is intentionally public; there is no local directory to enumerate.
- OIDC is authorization code + PKCE S256, one-use CAS state, browser cookie binding and nonce. Signature, exact issuer, client audience, azp (required for multiple audiences), exp, optional nbf and mandatory iat are verified. Future-issued and longer-than-one-day tokens are rejected with zero clock leeway. Explicit asymmetric algorithm allowlist: RS256 default; ES256 and EdDSA optional. Key type and declared algorithm must match; RSA keys are 2048–4096 bits; weak Ed25519 keys are refused. Critical headers and non-ID JWT types are refused.
- Discovery is at most 32KiB, JWKS 64KiB/16 keys, JWT 16KiB and token response 64KiB. Discovery/JWKS cache TTL is configurable up to one hour (default five minutes), unknown-key refresh has a cooldown (default 30 seconds). Metadata requests time out after five seconds, do not follow redirects, do not read proxy environment settings, and can reach only HTTPS endpoints at the issuer's origin or explicitly approved origins. JWKS keys are not a global users cache. An unknown kid during a successful refresh cooldown fails closed; legitimate rotation retries after cooldown. Discovery/JWKS transport, upstream failure and malformed-provider-document errors return503 rather than access denied. Failed refreshes use a short bounded retry backoff and do not consume the successful-refresh cooldown; invalid JWTs remain denied. Localhost HTTP requires an explicit test-only configuration flag.
- Durable caps default to 1,024 pending flows, 4,096 sessions, 4,096 credentials and 64 mappings. Counters and mutations use atomic CAS. Expired rows count against caps until cleaned. The embedding daemon must schedule bounded `prune_expired("flow"|"session"|"credential", cursor, limit<=128)` passes and retain cursors until each scan completes. Saturated caps refuse admission. Rebuilds/full user sync never occur on login or mount.
- This server does not terminate TLS. Default binding is expected on loopback behind an HTTPS proxy. Non-loopback requires a configured HTTPS origin and explicit trusted socket-peer IPs or bounded CIDRs; those proxy peers must send `X-Forwarded-Proto: https`. Restrict direct access with network policy/mTLS at the boundary. The crate neither validates client certificates nor treats headers from arbitrary peers as proof of TLS. It uses RustCrypto JWT/password implementations and ring-backed rustls HTTP transport; it does not claim a C-free dependency graph.

Testing covers a real locally signed Ed25519 IdP, PKCE and nonce, browser-binding/state replay (including concurrent callback), negative issuer/audience/azp/algorithm/signature/time/role cases, HTTP STS XML, token requirement/expiry/revocation, policy denial, persisted keys/admin/session state, cache bounds and canceled Argon lease ownership. No live external IdP, production HTTPS proxy, Kubernetes CSI or hardware fencing validation is claimed.

Primary references: [OIDC ID token validation](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation), [PKCE RFC 7636](https://www.rfc-editor.org/rfc/rfc7636.html#section-4), [OAuth security BCP RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), [JWT BCP RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html), [AWS STS API](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html), [RustCrypto password guide](https://rustcrypto.org/key-derivation/hashing-password.html), [Argon2 documentation](https://docs.rs/argon2/latest/argon2/), [jsonwebtoken documentation](https://docs.rs/jsonwebtoken/latest/jsonwebtoken/).

## Kubernetes proxy networks

`Config.trusted_proxy_cidrs` accepts up to 16 explicit IP networks alongside the existing exact-IP allowlist. It supports dynamic ingress Pod addresses without trusting forwarded headers from arbitrary peers. Matching proxies still must send exactly `X-Forwarded-Proto: https`. Pair the actual proxy network with Kubernetes NetworkPolicy namespace/pod restrictions; a CIDR is an address trust grant, not a verified proxy identity or TLS proof. The native environment field is `GAMJA_CONFIG__AUTH__TRUSTED_PROXY_CIDRS` with a JSON array. Unlisted nonloopback peers remain denied.
