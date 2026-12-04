//! AWS STS Query API routes (`AssumeRoleWithWebIdentity`, `AssumeRole`, `GetCallerIdentity`).

use crate::{
    Authority,
    http::wire::{field, form, iso8601, text},
    sigv4::SigV4Request,
    sts::assume::AssumeRoleRequest,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use model::{Error, Result, encoding::xml_escape as escape};
use std::collections::BTreeMap;

impl Authority {
    pub(super) async fn handle_sts_route<B>(
        &self,
        request: Request<B>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let (parts, incoming) = request.into_parts();
        let raw_body = streaming::http::collect_limited_body(incoming, 64 * 1024)
            .await
            .map_err(Error::from)?;
        let fields = form(&raw_body)?;
        if field(&fields, "Version")? != "2011-06-15" {
            return Err(Error::InvalidArgument("unsupported STS action".into()));
        }
        let xml = match field(&fields, "Action")? {
            "AssumeRoleWithWebIdentity" => self.assume_web_identity_xml(&fields).await?,
            "AssumeRole" => self.assume_role_xml(&parts, &raw_body, &fields).await?,
            "GetCallerIdentity" => self.caller_identity_xml(&parts, &raw_body, &fields).await?,
            _ => return Err(Error::InvalidArgument("unsupported STS action".into())),
        };
        let mut response = text(200, &xml);
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/xml; charset=utf-8"),
        );
        Ok(response)
    }

    async fn assume_web_identity_xml(&self, fields: &BTreeMap<String, String>) -> Result<String> {
        check_sts_params(
            fields,
            &[
                "Action",
                "Version",
                "RoleArn",
                "RoleSessionName",
                "WebIdentityToken",
                "DurationSeconds",
                "Policy",
            ],
        )?;
        let duration = parse_sts_duration(fields)?.unwrap_or(3600);
        let role_arn = field(fields, "RoleArn")?;
        let credential = self
            .assume_web_identity_with_policy(
                field(fields, "WebIdentityToken")?,
                role_arn,
                field(fields, "RoleSessionName")?,
                duration,
                fields.get("Policy").map(String::as_str),
            )
            .await?;
        Ok(format!(
            "<AssumeRoleWithWebIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>{}</AccessKeyId><SecretAccessKey>{}</SecretAccessKey><SessionToken>{}</SessionToken><Expiration>{}</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser></AssumeRoleWithWebIdentityResult><ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata></AssumeRoleWithWebIdentityResponse>",
            escape(&credential.access_key_id),
            escape(credential.secret_access_key.expose_secret()),
            escape(&credential.session_token),
            iso8601(credential.expiration),
            escape(&credential.principal),
            escape(role_arn),
            crate::random(16)?
        ))
    }

    async fn assume_role_xml(
        &self,
        parts: &http::request::Parts,
        raw_body: &[u8],
        fields: &BTreeMap<String, String>,
    ) -> Result<String> {
        check_sts_params(
            fields,
            &[
                "Action",
                "Version",
                "RoleArn",
                "RoleSessionName",
                "DurationSeconds",
                "Policy",
                "ExternalId",
            ],
        )?;
        let sigv4_req = SigV4Request {
            method: parts.method.as_str(),
            path: parts.uri.path(),
            query: parts.uri.query().unwrap_or(""),
            headers: &parts.headers,
            body: raw_body,
        };
        let duration = parse_sts_duration(fields)?;
        let assumed = self
            .assume_role_sigv4(
                sigv4_req,
                AssumeRoleRequest {
                    role_arn: field(fields, "RoleArn")?,
                    role_session_name: field(fields, "RoleSessionName")?,
                    duration_seconds: duration,
                    policy_json: fields.get("Policy").map(String::as_str),
                    external_id: fields.get("ExternalId").map(String::as_str),
                },
            )
            .await?;
        Ok(format!(
            "<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleResult><Credentials><AccessKeyId>{}</AccessKeyId><SecretAccessKey>{}</SecretAccessKey><SessionToken>{}</SessionToken><Expiration>{}</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser></AssumeRoleResult><ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata></AssumeRoleResponse>",
            escape(&assumed.credentials.access_key_id),
            escape(assumed.credentials.secret_access_key.expose_secret()),
            escape(&assumed.credentials.session_token),
            iso8601(assumed.credentials.expiration),
            escape(&assumed.assumed_role_id),
            escape(&assumed.assumed_role_arn),
            crate::random(16)?
        ))
    }

    async fn caller_identity_xml(
        &self,
        parts: &http::request::Parts,
        raw_body: &[u8],
        fields: &BTreeMap<String, String>,
    ) -> Result<String> {
        check_sts_params(fields, &["Action", "Version"])?;
        let sigv4_req = SigV4Request {
            method: parts.method.as_str(),
            path: parts.uri.path(),
            query: parts.uri.query().unwrap_or(""),
            headers: &parts.headers,
            body: raw_body,
        };
        let caller = self.get_caller_identity_sigv4(sigv4_req).await?;
        Ok(format!(
            "<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><GetCallerIdentityResult><Arn>{}</Arn><UserId>{}</UserId><Account>{}</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata></GetCallerIdentityResponse>",
            escape(&caller.arn),
            escape(&caller.user_id),
            escape(&caller.account_id),
            crate::random(16)?
        ))
    }
}

fn check_sts_params(fields: &BTreeMap<String, String>, allowed: &[&str]) -> Result<()> {
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        return Err(Error::InvalidArgument("unsupported STS parameter".into()));
    }
    Ok(())
}

fn parse_sts_duration(fields: &BTreeMap<String, String>) -> Result<Option<u64>> {
    fields
        .get("DurationSeconds")
        .map(|v| v.parse::<u64>())
        .transpose()
        .map_err(|_| Error::InvalidArgument("invalid duration".into()))
}
