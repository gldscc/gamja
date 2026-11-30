//! HTTP/1.1 framing, chunked decoding, XML responses, and SigV4/RBAC verification.

mod auth;
mod framing;
mod xml;

#[allow(unused_imports)]
pub(crate) use auth::{
    PreAuthContext, hmac_sha256, pre_authorize_request, verify_payload_or_signature,
    verify_sigv4_headers, verify_sigv4_signature,
};
#[allow(unused_imports)]
pub(crate) use framing::{
    BodyReadError, ChunkedDecoder, MAX_BRANCH_BODY_BYTES, MAX_HEAD_BYTES, ParsedRequestHead,
    ProxyTimeouts, RawHttpRequest, ReadHeadError, RequestFraming, header_value, parse_request_head,
    read_full_body_with_limit, read_http_head_from, should_keep_alive, validate_request_framing,
};
pub(super) use framing::{IO_BUF_BYTES, find_double_crlf, is_hop_by_hop_connection_hdr};
#[allow(unused_imports)]
pub(crate) use xml::{
    branch_response_headers, map_object_error, parse_bucket_key_query, percent_decode,
    write_all_timed, write_error_xml, xml_escape,
};
