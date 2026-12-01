use super::{CreateServiceAccountRequest, UpdateServiceAccountRequest};
use crate::Authority;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode};
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};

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
                    json_response(StatusCode::CREATED, &created)
                }
                http::Method::GET => {
                    let accounts = self.list_service_accounts(cookie).await?;
                    json_response(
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
                json_response(StatusCode::OK, &summary)
            }
            http::Method::PATCH => {
                if cookie.is_empty() || csrf.is_empty() {
                    return Err(Error::Unauthorized);
                }
                let input: UpdateServiceAccountRequest = read_json_body(request).await?;
                let summary = self
                    .update_service_account(cookie, csrf, access_key, input)
                    .await?;
                json_response(StatusCode::OK, &summary)
            }
            http::Method::DELETE => {
                self.revoke_service_account(cookie, csrf, access_key)
                    .await?;
                Ok(empty_response(StatusCode::NO_CONTENT))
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
        .map_err(|_| Error::InvalidArgument("body exceeds64KiB or incomplete"))?;
    serde_json::from_slice(&body).map_err(|_| Error::InvalidArgument("invalid JSON body"))
}

fn json_response(status: StatusCode, value: &impl Serialize) -> Result<Response<Full<Bytes>>> {
    let encoded = serde_json::to_vec(value).map_err(|e| Error::Backend(Box::new(e)))?;
    let mut response = Response::new(Full::new(Bytes::from(encoded)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/json"),
    );
    apply_security_headers(&mut response);
    Ok(response)
}

fn empty_response(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    apply_security_headers(&mut response);
    response
}

fn apply_security_headers(response: &mut Response<Full<Bytes>>) {
    response.headers_mut().insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        http::header::X_CONTENT_TYPE_OPTIONS,
        http::HeaderValue::from_static("nosniff"),
    );
}
