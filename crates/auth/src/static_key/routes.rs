#![forbid(unsafe_code)]
//! HTTP management routes for `/auth/v1/static-keys` (`AKIA...` static IAM access keys).

use super::{CreateStaticKeyRequest, UpdateStaticKeyRequest};
use crate::{
    Authority,
    http::wire::{bytes_response, json, json_status},
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response};
use model::{Error, Result};

impl Authority {
    pub(crate) async fn handle_static_key_route<B>(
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
        if path == "/auth/v1/static-keys" {
            return match *method {
                http::Method::POST => {
                    let bytes =
                        streaming::http::collect_limited_body(request.into_body(), 64 * 1024)
                            .await
                            .map_err(Error::from)?;
                    let input: CreateStaticKeyRequest = serde_json::from_slice(&bytes)
                        .map_err(|_| Error::InvalidArgument("invalid JSON body".into()))?;
                    let created = self.create_static_key(cookie, csrf, input).await?;
                    json_status(http::StatusCode::CREATED, &created)
                }
                http::Method::GET => {
                    let keys = self.list_static_keys(cookie).await?;
                    json(&serde_json::json!({ "static_keys": keys }))
                }
                _ => Err(Error::NotFound),
            };
        }

        let Some(access_key) = path
            .strip_prefix("/auth/v1/static-keys/")
            .filter(|id| !id.is_empty() && !id.contains('/'))
        else {
            return Err(Error::NotFound);
        };

        match *method {
            http::Method::GET => {
                let summary = self.get_static_key(cookie, access_key).await?;
                json(&summary)
            }
            http::Method::PATCH => {
                let bytes = streaming::http::collect_limited_body(request.into_body(), 64 * 1024)
                    .await
                    .map_err(Error::from)?;
                let input: UpdateStaticKeyRequest = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::InvalidArgument("invalid JSON body".into()))?;
                let summary = self
                    .update_static_key(cookie, csrf, access_key, input)
                    .await?;
                json(&summary)
            }
            http::Method::DELETE => {
                self.revoke_static_key(cookie, csrf, access_key).await?;
                Ok(bytes_response(204, None, Bytes::new()))
            }
            _ => Err(Error::NotFound),
        }
    }
}
