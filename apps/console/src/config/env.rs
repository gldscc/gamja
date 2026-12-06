//! Environment variable overrides for [`ConsoleConfig`].

use super::{
    BASE_SPEC, ConsoleConfig,
    types::{SamlSettings, ScimSettings},
};
use gateway_kit::{EnvReader, split_csv_entries};
use model::{Error, Result, env as gamja_env};
use std::path::PathBuf;

impl ConsoleConfig {
    pub(super) fn apply_env_with(&mut self, get: impl Fn(&str) -> Option<String>) -> Result<()> {
        let env = EnvReader::new(get);
        self.base_mut().apply_env(&env, &BASE_SPEC)?;
        self.origin_view_mut()
            .apply_env(&env, &[gamja_env::PUBLIC_ORIGIN])?;
        env.set_opt_str("GAMJA_S3_ENDPOINT", &mut self.s3_endpoint);
        env.set_opt_str("GAMJA_TABLE_ENDPOINT", &mut self.table_endpoint);
        env.set_opt_str("GAMJA_WEBDAV_ENDPOINT", &mut self.webdav_endpoint);
        env.set_str("GAMJA_NFS_HOST", &mut self.nfs_public_host);
        env.set_parsed(
            "GAMJA_NFS_PORT",
            &mut self.nfs_public_port,
            "invalid GAMJA_NFS_PORT",
        )?;
        env.set_opt_str("GAMJA_REGISTRY_ENDPOINT", &mut self.registry_endpoint);
        env.set_path(
            "GAMJA_CONSOLE_UPLOAD_WORK_DIR",
            &mut self.upload_work_directory,
        );
        env.set_bool(
            "GAMJA_CONSOLE_ALLOW_DIRECT_ADMIN",
            &mut self.allow_direct_admin,
        )?;
        env.set_parsed(
            "GAMJA_CONSOLE_INTERVAL_SECS",
            &mut self.interval_seconds,
            "invalid GAMJA_CONSOLE_INTERVAL_SECS",
        )?;
        env.set_parsed(
            "GAMJA_CONSOLE_HISTORY_SAMPLES",
            &mut self.history_samples,
            "invalid GAMJA_CONSOLE_HISTORY_SAMPLES",
        )?;
        if let Some(v) = env.get("GAMJA_CONSOLE_REGISTRY_ROLES_JSON") {
            self.registry_roles = serde_json::from_str(&v).map_err(|e| {
                Error::invalid_input("invalid GAMJA_CONSOLE_REGISTRY_ROLES_JSON", e)
            })?;
        }
        self.apply_auth_env(&env)?;
        env.set_opt_str(gamja_env::AUTOPILOT_URL, &mut self.autopilot_url);
        env.set_opt_str(
            gamja_env::AUTOPILOT_OPERATOR_TOKEN,
            &mut self.autopilot_operator_token,
        );
        env.set_opt_str(
            gamja_env::AUTOPILOT_INGEST_TOKEN,
            &mut self.autopilot_ingest_token,
        );
        Ok(())
    }

    fn apply_auth_env<F: Fn(&str) -> Option<String>>(&mut self, env: &EnvReader<F>) -> Result<()> {
        if let Some(v) = env.get("GAMJA_ADMIN_BOOTSTRAP_PASSWORD") {
            if env.has("GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE") {
                return Err(Error::InvalidArgument(
                    "GAMJA_ADMIN_BOOTSTRAP_PASSWORD and GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE are mutually exclusive".into(),
                ));
            }
            self.auth.bootstrap_admin_password = Some(contracts::SecretString::new(v));
        } else if let Some(v) = env.get("GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE") {
            let path = PathBuf::from(v);
            if !path.is_absolute() {
                return Err(Error::InvalidArgument(
                    "GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE must be an absolute path".into(),
                ));
            }
            self.auth.bootstrap_admin_password_file = Some(path);
        }
        if let Some(v) = env.get("GAMJA_RBAC_POLICY_CSV") {
            let scopes = env
                .get("GAMJA_RBAC_SCOPES")
                .map(|s| split_csv_entries(&s))
                .unwrap_or_else(|| vec!["groups".to_owned()]);
            self.auth.rbac = Some(auth::rbac::Settings {
                scopes,
                default_role: env.get("GAMJA_RBAC_DEFAULT_ROLE"),
                policy_csv: v,
            });
        }
        if let (Some(entity_id), Some(sso_url)) = (
            env.get("GAMJA_SAML_ENTITY_ID"),
            env.get("GAMJA_SAML_SSO_URL"),
        ) {
            let mut core = auth::SamlCore::new(entity_id, sso_url);
            core.sp_entity_id = env.get("GAMJA_SAML_SP_ENTITY_ID");
            if let Some(v) = env.get("GAMJA_SAML_GROUPS_ATTR") {
                core.groups_attribute = v;
            }
            if let Some(v) = env.get("GAMJA_SAML_ROLES_ATTR") {
                core.roles_attribute = v;
            }
            if let Some(v) = env.get("GAMJA_SAML_EMAIL_ATTR") {
                core.email_attribute = v;
            }
            if let Some(v) = env.get("GAMJA_SAML_NAME_ATTR") {
                core.name_attribute = v;
            }
            core.label = env.get("GAMJA_SAML_LABEL");
            self.auth.saml = Some(SamlSettings {
                core,
                idp_certificate_pem: env.get("GAMJA_SAML_IDP_CERT_PEM"),
                idp_certificate_file: env.get("GAMJA_SAML_IDP_CERT_FILE").map(PathBuf::from),
                clock_skew_seconds: None,
            });
        }
        if let Some(enabled) = env.get_bool("GAMJA_SCIM_ENABLED")? {
            self.auth.scim = Some(ScimSettings {
                enabled,
                bearer_token_env: env.get("GAMJA_SCIM_BEARER_TOKEN_ENV"),
            });
        }
        Ok(())
    }
}
