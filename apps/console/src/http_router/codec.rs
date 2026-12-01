use crate::{ops_proxy::OpsProxyService, shared::proxy_transport::ProxyTransport};
use model::{Error, Result};
use std::sync::Arc;

pub(super) use crate::shared::response_helpers::{
    BoxBody as RouterBoxBody, apply_security_headers, boxed_text, bytes_response, json_response,
    parse_json, parse_optional_json, parse_query, parse_seq_limit_query, query_param,
    read_json_body, to_val,
};
pub(super) use contracts::validation::validate_segment_id;

pub(super) async fn run_blocking<T, F>(f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    ProxyTransport::run_blocking("console worker failed", f).await
}

pub(super) async fn run_ops<T, F>(ops: &Arc<OpsProxyService>, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce(&OpsProxyService) -> Result<T> + Send + 'static,
{
    let ops = Arc::clone(ops);
    run_blocking(move || f(&ops)).await
}

pub(super) fn map_error_response(err: &Error) -> http::Response<RouterBoxBody> {
    let mut response = transport::http_json::gateway_error_response(err);
    apply_security_headers(&mut response);
    response
}

#[cfg(test)]
pub(crate) fn _validate_origin_url(origin: &str) -> bool {
    url::Url::parse(origin).is_ok()
}
