//! PostgreSQL v3 authentication handshake (`SCRAM-SHA-256`, AWS `rds-db:connect`, loopback trust).

use super::{
    codec::{
        BackendBuf, FrontendMessage, parse_cleartext_password, parse_sasl_initial_response,
        read_frontend_message,
    },
    session::PgConnContext,
};
use crate::auth::{ScramVerifier, rds_iam::looks_like_rds_auth_token};
use contracts::rdb::{RdbError, RdbErrorCode, RdbResult, RdbSessionContext};
use tokio::io::{AsyncRead, AsyncWrite};

/// Authenticate the startup user over `stream`, returning `is_superuser`.
pub async fn authenticate_connection<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    ctx: &PgConnContext,
    session: &RdbSessionContext,
    out: &mut BackendBuf,
) -> RdbResult<bool> {
    let role = ctx
        .backend
        .get_role_auth_info(&session.cluster, &session.user)
        .await?;
    if !role.can_login {
        return Err(RdbError::new(
            RdbErrorCode::InvalidAuthorization,
            format!("role \"{}\" is not permitted to log in", role.role_name),
        ));
    }

    if role.has_rds_iam {
        authenticate_rds_iam(stream, ctx, session, out, role.scram_verifier.as_deref()).await?;
        return Ok(role.is_superuser);
    }
    if let Some(ref verifier_str) = role.scram_verifier {
        authenticate_scram(stream, out, verifier_str).await?;
        return Ok(role.is_superuser);
    }

    let is_loopback = ctx.peer_ip.is_some_and(|ip| ip.is_loopback());
    if ctx.iam_verifier.allows_insecure_loopback() && is_loopback {
        out.auth_ok();
        return Ok(role.is_superuser);
    }
    Err(RdbError::new(
        RdbErrorCode::InvalidPassword,
        format!(
            "password authentication failed for user \"{}\"",
            role.role_name
        ),
    ))
}

async fn authenticate_rds_iam<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    ctx: &PgConnContext,
    session: &RdbSessionContext,
    out: &mut BackendBuf,
    scram_verifier: Option<&str>,
) -> RdbResult<()> {
    out.auth_cleartext();
    out.flush_to(stream).await?;

    let msg = read_frontend_message(stream)
        .await?
        .ok_or_else(|| RdbError::new(RdbErrorCode::InvalidPassword, "missing password message"))?;
    let FrontendMessage::Password(body) = msg else {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "expected PasswordMessage",
        ));
    };
    let password = parse_cleartext_password(&body)?;

    if looks_like_rds_auth_token(&password) || scram_verifier.is_none() {
        let _id = ctx
            .iam_verifier
            .verify_connect_token(&password, &session.user, ctx.peer_ip, ctx.is_tls)
            .await?;
        out.auth_ok();
        return Ok(());
    }

    if let Some(raw_verifier) = scram_verifier {
        let parsed = ScramVerifier::parse(raw_verifier)?;
        if parsed.verify_cleartext(&password) {
            out.auth_ok();
            return Ok(());
        }
    }
    Err(RdbError::new(
        RdbErrorCode::InvalidPassword,
        format!(
            "password authentication failed for user \"{}\"",
            session.user
        ),
    ))
}

async fn authenticate_scram<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    out: &mut BackendBuf,
    verifier_str: &str,
) -> RdbResult<()> {
    let verifier = ScramVerifier::parse(verifier_str)?;
    out.auth_sasl_scram();
    out.flush_to(stream).await?;

    let first_msg = read_frontend_message(stream).await?.ok_or_else(|| {
        RdbError::new(RdbErrorCode::InvalidPassword, "missing SASLInitialResponse")
    })?;
    let FrontendMessage::Password(body) = first_msg else {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "expected SASLInitialResponse",
        ));
    };
    let (mech, client_first_bytes) = parse_sasl_initial_response(&body)?;
    if mech != "SCRAM-SHA-256" {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            format!("unsupported SASL mechanism {mech}"),
        ));
    }
    let client_first = std::str::from_utf8(&client_first_bytes)
        .map_err(|_| RdbError::new(RdbErrorCode::InvalidPassword, "invalid UTF-8 in SCRAM"))?;
    let server_first = verifier.begin_handshake(client_first)?;
    out.auth_sasl_continue(&server_first.server_first_message);
    out.flush_to(stream).await?;

    let final_msg = read_frontend_message(stream)
        .await?
        .ok_or_else(|| RdbError::new(RdbErrorCode::InvalidPassword, "missing SASLResponse"))?;
    let FrontendMessage::Password(final_body) = final_msg else {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "expected SASLResponse",
        ));
    };
    let client_final = std::str::from_utf8(&final_body)
        .map_err(|_| RdbError::new(RdbErrorCode::InvalidPassword, "invalid UTF-8 in SCRAM"))?;
    let server_final = server_first.finish_handshake(client_final)?;
    out.auth_sasl_final(&server_final);
    out.auth_ok();
    Ok(())
}
