//! Natural-language cluster question dispatch (`gamja ask`).

use crate::{
    ArgCursor,
    http_client::{console_login, http_post_json, origin_of},
    output::{OutputFormat, print_json_bytes},
    remote::ConnectionFlags,
};
use model::{Error, Result};
use serde_json::json;
use std::{env, ffi::OsString, time::Duration};

pub fn run_ask(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut autopilot_url = conn.autopilot_url.clone();
    let mut console_url = conn.console_url.clone();
    let username = env::var(model::env::CONSOLE_USER).ok();
    let password = env::var(model::env::CONSOLE_PASSWORD).ok();
    let mut cookie = env::var(model::env::CONSOLE_COOKIE).ok();
    let mut csrf = env::var(model::env::CONSOLE_CSRF).ok();
    let mut bearer_token = conn
        .token
        .clone()
        .or_else(|| env::var(model::env::AUTOPILOT_OPERATOR_TOKEN).ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let mut user_arg = username;
    let mut pass_arg = password;
    let mut question_parts = Vec::new();

    let mut cursor = ArgCursor::new(args);
    while let Some(arg) = cursor.next_flag()? {
        match arg {
            "--autopilot-url" => {
                autopilot_url = Some(cursor.next_string("--autopilot-url requires an HTTP URL")?);
            }
            "--console" | "--console-url" => {
                console_url = Some(cursor.next_string("--console requires an HTTP URL")?);
            }
            "--token" => {
                bearer_token = Some(cursor.next_string("--token requires a bearer token")?);
            }
            "--username" => user_arg = Some(cursor.next_string("--username requires a user")?),
            "--password" => {
                pass_arg = Some(cursor.next_string("--password requires a password")?);
            }
            "--cookie" => cookie = Some(cursor.next_string("--cookie requires a header value")?),
            "--csrf" => csrf = Some(cursor.next_string("--csrf requires a token")?),
            other => question_parts.push(other.to_owned()),
        }
    }

    let question = question_parts.join(" ").trim().to_owned();
    if question.is_empty() {
        return Err(Error::InvalidArgument(
            "usage: gamja ask \"<question>\" [--autopilot-url <http://host:8082> | --console <http://host:8080>] [--username <u> --password <p>]".into(),
        ));
    }
    let timeout = Duration::from_secs(30);

    let (ask_url, resp) = if let Some(autopilot) = autopilot_url {
        let origin = origin_of(&autopilot)?;
        let url = format!("{origin}/v1/autopilot/ask");
        let auth_header = bearer_token.map(|tok| format!("Bearer {tok}"));
        let mut headers: Vec<(&str, &str)> = Vec::new();
        if let Some(auth) = auth_header.as_deref() {
            headers.push(("Authorization", auth));
        }
        let resp = http_post_json(&url, &headers, &json!({ "question": question }), timeout)?;
        ("gamja-autopilot", resp)
    } else if let Some(console) = console_url {
        let origin = origin_of(&console)?;
        if cookie.is_none()
            && let (Some(u), Some(p)) = (user_arg.as_deref(), pass_arg.as_deref())
        {
            let sess = console_login(&origin, u, p, timeout)?;
            cookie = sess.cookie;
            if csrf.is_none() {
                csrf = sess.csrf_token;
            }
        }
        let mut headers: Vec<(&str, &str)> = vec![("Origin", &origin)];
        if let Some(c) = cookie.as_deref() {
            headers.push(("Cookie", c));
        }
        if let Some(t) = csrf.as_deref() {
            headers.push(("X-CSRF-Token", t));
        }
        let url = format!("{origin}/console/api/autopilot/ask");
        let resp = http_post_json(&url, &headers, &json!({ "question": question }), timeout)?;
        ("console autopilot", resp)
    } else {
        return Err(Error::InvalidArgument(
            "gamja ask requires --autopilot-url <http://host:8082>, GAMJA_AUTOPILOT_URL, --console <http://host:8080>, GAMJA_CONSOLE, or context autopilot_url/console".into(),
        ));
    };

    if resp.status == 401 || resp.status == 403 {
        return Err(Error::Unauthorized);
    }
    if resp.status >= 400 {
        let msg = String::from_utf8_lossy(&resp.body).into_owned();
        return Err(Error::backend_message(format!(
            "{ask_url} returned HTTP {}: {}",
            resp.status, msg
        )));
    }

    print_json_bytes(format, &resp.body, "invalid autopilot JSON response")
}
