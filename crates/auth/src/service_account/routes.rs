use super::{CreateServiceAccountRequest, UpdateServiceAccountRequest};
use crate::{
    Authority,
    http::wire::{bytes_response, json_status},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode};
use model::{Error, Result};
use serde::de::DeserializeOwned;

const MAX_BODY_BYTES: usize = 64 * 1024;

impl Authority {
    pub(crate) async fn handle_service_account_route<B>(
        &self,
        method: &http::Method,
        path: &str,
        cookie: &str,
        csrf: &str,
        request: Request<B>,
    ) -> Result<Response<Full<Bytes>>>
    where
        B: BodyExt<Data = Bytes>,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if path == "/auth/service-accounts" {
            return match *method {
                http::Method::POST => {
                    if cookie.is_empty() || csrf.is_empty() {
                        return Err(Error::Unauthorized);
                    }
                    let input: CreateServiceAccountRequest = read_json_body(request).await?;
                    let created = self.create_service_account(cookie, csrf, input).await?;
                    json_status(StatusCode::CREATED, &created)
                }
                http::Method::GET => {
                    let accounts = self.list_service_accounts(cookie).await?;
                    json_status(
                        StatusCode::OK,
                        &serde_json::json!({ "service_accounts": accounts }),
                    )
                }
                _ => Err(Error::NotFound),
            };
        }

        let Some(access_key) = path
            .strip_prefix("/auth/service-accounts/")
            .filter(|id| !id.is_empty() && !id.contains('/'))
        else {
            return Err(Error::NotFound);
        };

        match *method {
            http::Method::GET => {
                let summary = self.get_service_account(cookie, access_key).await?;
                json_status(StatusCode::OK, &summary)
            }
            http::Method::PATCH => {
                if cookie.is_empty() || csrf.is_empty() {
                    return Err(Error::Unauthorized);
                }
                let input: UpdateServiceAccountRequest = read_json_body(request).await?;
                let summary = self
                    .update_service_account(cookie, csrf, access_key, input)
                    .await?;
                json_status(StatusCode::OK, &summary)
            }
            http::Method::DELETE => {
                self.revoke_service_account(cookie, csrf, access_key)
                    .await?;
                Ok(bytes_response(
                    StatusCode::NO_CONTENT.as_u16(),
                    None,
                    Bytes::new(),
                ))
            }
            _ => Err(Error::NotFound),
        }
    }
}

async fn read_json_body<T: DeserializeOwned, B>(request: Request<B>) -> Result<T>
where
    B: BodyExt<Data = Bytes>,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let body = streaming::http::collect_limited_body(request.into_body(), MAX_BODY_BYTES)
        .await
        .map_err(Error::from)?;
    serde_json::from_slice(&body).map_err(|_| Error::InvalidArgument("invalid JSON body".into()))
}
