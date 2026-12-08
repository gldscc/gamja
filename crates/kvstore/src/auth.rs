//! Clean authentication callback boundary for KVStore sessions.

use contracts::SecretString;
use model::crypto::ct_eq;

/// Port trait for verifying `AUTH` / `HELLO ... AUTH` credentials.
///
/// Implementations live in higher layers (e.g., gateways) so `crates/kvstore`
/// remains strictly isolated from `crates/auth`.
pub trait AuthVerifier: Send + Sync {
    /// Verify `(username, password)`.
    ///
    /// For single-argument `AUTH <password>`, `username` is `"default"`.
    /// Returns `Ok(())` on success, or `Err(error_message)` on rejection
    /// (without a leading `-`).
    fn verify(&self, username: &str, password: &str) -> Result<(), String>;
}

/// Simple constant-time single-password verifier for tests and basic setups.
///
/// The stored password is held in [`SecretString`] so `Debug` output never
/// discloses the credential.
#[derive(Debug, Clone)]
pub struct StaticPasswordAuth {
    username: String,
    password: SecretString,
}

impl StaticPasswordAuth {
    /// Create a verifier accepting `username` (e.g. `"default"`) and `password`.
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> Self {
        Self {
            username: username.into(),
            password: SecretString::new(password),
        }
    }
}

impl AuthVerifier for StaticPasswordAuth {
    fn verify(&self, username: &str, password: &str) -> Result<(), String> {
        let user_ok = ct_eq(username.as_bytes(), self.username.as_bytes());
        let pass_ok = ct_eq(
            password.as_bytes(),
            self.password.expose_secret().as_bytes(),
        );
        if user_ok && pass_ok {
            Ok(())
        } else {
            Err("WRONGPASS invalid username-password pair or user is disabled.".to_owned())
        }
    }
}
