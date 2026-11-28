#![forbid(unsafe_code)]
//! FastCDC content-defined chunking, cross-repo deduplication, and `O(log chunks)` range streaming.

pub(crate) mod chunker;
mod store;

pub(crate) use store::{
    CdcChunkSpan, chunk_object_key, delete_blob, head_blob, load_blob, load_blob_from_ports,
    mount_blob, publish_upload, stream_range,
};
