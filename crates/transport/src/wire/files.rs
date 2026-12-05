//! Wire framing for `/v1/files*` (`contracts::files::FilesPort`, commands `60..=79`).
//!
//! Control/metadata operations serialize POD DTOs cleanly inside `GJRPCREQ`/`GJRPCRSP`
//! envelopes while preserving exact [`FilesError`] and [`WriteGroupError`] variants.
//! Data transfers stream over `/v1/files/read` (`GJRPCSTM`) and `/v1/files/write`
//! (length-prefixed header + raw payload bytes) with O(64 KiB) server memory.

use super::{Decoder, Encoder, MAX_MESSAGE, MAX_METADATA};
use contracts::files::{
    EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes, FilesError,
    FilesResult, PropertyChange, TreeEditRequest, WriteGroupError, WritePrecondition,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

pub(crate) const PATH: &str = "/v1/files";
pub(crate) const PATH_READ: &str = "/v1/files/read";
pub(crate) const PATH_WRITE: &str = "/v1/files/write";

pub(crate) const CMD_EXPORT_INFO: u8 = 60;
pub(crate) const CMD_GETATTR: u8 = 61;
pub(crate) const CMD_LOOKUP: u8 = 62;
pub(crate) const CMD_PARENT: u8 = 63;
pub(crate) const CMD_READDIR: u8 = 64;
pub(crate) const CMD_CREATE: u8 = 65;
pub(crate) const CMD_REMOVE: u8 = 66;
pub(crate) const CMD_RENAME: u8 = 67;
pub(crate) const CMD_SETATTR: u8 = 68;
pub(crate) const CMD_COMMIT: u8 = 69;
pub(crate) const CMD_READLINK: u8 = 70;
pub(crate) const CMD_LINK: u8 = 71;
pub(crate) const CMD_OPEN: u8 = 72;
pub(crate) const CMD_CLOSE: u8 = 73;
pub(crate) const CMD_READ: u8 = 74;
pub(crate) const CMD_WRITE: u8 = 75;
pub(crate) const CMD_WRITE_GROUP: u8 = 76;
pub(crate) const CMD_PROPERTIES_GET: u8 = 77;
pub(crate) const CMD_PROPERTIES_PATCH: u8 = 78;
pub(crate) const CMD_TREE_COPY_MOVE: u8 = 79;

/// Maximum serialized header bytes preceding a `/v1/files/write` streaming payload.
pub(crate) const MAX_WRITE_HEADER_BYTES: usize = 64 * 1024;
/// Maximum single in-memory write slice accepted for `write`/`write_checked` (4 MiB).
pub(crate) const MAX_SINGLE_WRITE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum aggregate payload bytes accepted across a `write_group` batch (8 MiB).
pub(crate) const MAX_WRITE_GROUP_BYTES: usize = 8 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LookupReq {
    pub directory: u64,
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReaddirReq {
    pub directory: u64,
    pub after_cookie: Option<u64>,
    pub after_name: Option<String>,
    pub limit: usize,
    #[serde(default)]
    pub include_attrs: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateReq {
    pub directory: u64,
    pub name: String,
    pub kind: FileKind,
    pub attributes: FileSetAttributes,
    pub exclusive_verifier: Option<[u8; 8]>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RemoveReq {
    pub directory: u64,
    pub name: String,
    pub condition: Option<EntryCondition>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RenameReq {
    pub source_directory: u64,
    pub source: String,
    pub target_directory: u64,
    pub target: String,
    pub conditions: Option<(EntryCondition, EntryCondition)>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SetattrReq {
    pub inode: u64,
    pub attributes: FileSetAttributes,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CommitReq {
    pub inode: u64,
    pub offset: u64,
    pub count: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LinkReq {
    pub inode: u64,
    pub directory: u64,
    pub name: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ReadReq {
    pub inode: u64,
    pub version: Option<(u64, u64)>,
    pub offset: u64,
    pub length: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WriteHeader {
    Write {
        inode: u64,
        offset: u64,
        length: usize,
    },
    WriteChecked {
        inode: u64,
        generation: u64,
        change: u64,
        offset: u64,
        length: usize,
    },
    ReplaceFile {
        parent: u64,
        name: String,
        condition: EntryCondition,
        application_metadata: Vec<u8>,
        properties: Option<Vec<FileProperty>>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WriteGroupItemHeader {
    pub inode: u64,
    pub offset: u64,
    pub length: usize,
    pub precondition: Option<WritePrecondition>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PropertiesPatchReq {
    pub parent: u64,
    pub name: String,
    pub condition: EntryCondition,
    pub changes: Vec<PropertyChange>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum TreeOpReq {
    TreeEpoch,
    TreeEdit(TreeEditRequest),
    MetadataForVersion {
        inode: u64,
        generation: u64,
        change: u64,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MetadataForVersionReply {
    pub digest: Option<[u8; 32]>,
    pub metadata: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WireFilesResult<T> {
    Ok { value: T },
    Err { error: FilesError },
}

impl<T> From<FilesResult<T>> for WireFilesResult<T> {
    fn from(res: FilesResult<T>) -> Self {
        match res {
            Ok(value) => Self::Ok { value },
            Err(error) => Self::Err { error },
        }
    }
}

impl<T> From<WireFilesResult<T>> for FilesResult<T> {
    fn from(wire: WireFilesResult<T>) -> Self {
        match wire {
            WireFilesResult::Ok { value } => Ok(value),
            WireFilesResult::Err { error } => Err(error),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum WireWriteGroupResult {
    Ok { counts: Vec<usize> },
    Err { error: WriteGroupError },
}

pub(crate) fn encode_json_request<T: Serialize>(cmd: u8, payload: &T) -> Result<Encoder> {
    let json = serde_json::to_vec(payload)
        .map_err(|_| Error::InvalidArgument("failed to encode files RPC request".into()))?;
    if json.len() > MAX_MESSAGE - 32 {
        return Err(Error::InvalidArgument(
            "files RPC request exceeds limit".into(),
        ));
    }
    let mut enc = Encoder::request(cmd);
    enc.u32(model::binary::checked_u32_len(
        json.len(),
        "files RPC request JSON",
    )?);
    // Append payload bytes directly via raw slices using Encoder helpers.
    encode_bytes_into(&mut enc, &json);
    Ok(enc)
}

pub(crate) fn decode_json_payload<T: DeserializeOwned>(d: &mut Decoder<'_>) -> Result<T> {
    let len = d.u32()? as usize;
    if len > MAX_MESSAGE - 32 {
        return Err(Error::InvalidArgument(
            "files RPC payload exceeds limit".into(),
        ));
    }
    let raw = d.take(len)?;
    serde_json::from_slice(raw)
        .map_err(|_| Error::InvalidArgument("malformed files RPC JSON payload".into()))
}

pub(crate) fn encode_files_result<T: Serialize>(res: FilesResult<T>) -> Result<Vec<u8>> {
    let wrapped = WireFilesResult::from(res);
    encode_json_response(&wrapped)
}

pub(crate) fn encode_json_response<T: Serialize>(payload: &T) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(payload).map_err(Error::backend)?;
    if json.len() > MAX_MESSAGE - 32 {
        return Err(Error::ResourceExhausted(
            "files RPC response exceeds limit".into(),
        ));
    }
    let mut enc = Encoder::response();
    enc.u32(model::binary::checked_u32_len(
        json.len(),
        "files RPC response JSON",
    )?);
    encode_bytes_into(&mut enc, &json);
    enc.finish()
}

pub(crate) fn decode_files_result<T: DeserializeOwned>(
    d: &mut Decoder<'_>,
) -> Result<FilesResult<T>> {
    let wrapped: WireFilesResult<T> = decode_json_payload(d)
        .map_err(|_| Error::Corruption("malformed files RPC response".into()))?;
    Ok(wrapped.into())
}

pub(crate) fn decode_write_group_result(
    d: &mut Decoder<'_>,
) -> Result<std::result::Result<Vec<usize>, WriteGroupError>> {
    let wrapped: WireWriteGroupResult = decode_json_payload(d)
        .map_err(|_| Error::Corruption("malformed write_group RPC response".into()))?;
    Ok(match wrapped {
        WireWriteGroupResult::Ok { counts } => Ok(counts),
        WireWriteGroupResult::Err { error } => Err(error),
    })
}

pub(crate) fn validate_replace_header(
    application_metadata: &[u8],
    properties: Option<&[FileProperty]>,
) -> Result<()> {
    if application_metadata.len() > MAX_METADATA {
        return Err(Error::InvalidArgument(
            "replace_file application metadata exceeds 16 KiB".into(),
        ));
    }
    if let Some(props) = properties
        && props.len() > contracts::files::MAX_PROPERTY_CHANGES
    {
        return Err(Error::InvalidArgument(
            "replace_file properties exceed limit".into(),
        ));
    }
    Ok(())
}

pub(crate) fn write_upload_prefix<T: Serialize>(cmd: u8, header_dto: &T) -> Result<Vec<u8>> {
    let header_bytes = encode_json_request(cmd, header_dto)?.finish()?;
    if header_bytes.len() > MAX_WRITE_HEADER_BYTES {
        return Err(Error::InvalidArgument(
            "files write header exceeds limit".into(),
        ));
    }
    let header_len = model::binary::checked_u32_len(header_bytes.len(), "files write header")?;
    let mut prefix = Vec::with_capacity(4 + header_bytes.len());
    prefix.extend_from_slice(&header_len.to_le_bytes());
    prefix.extend_from_slice(&header_bytes);
    Ok(prefix)
}

pub(crate) fn encode_bytes_into(enc: &mut Encoder, bytes: &[u8]) {
    enc.raw_slice(bytes);
}

pub(crate) fn write_result_from_attributes(res: FilesResult<FileAttributes>) -> Result<Vec<u8>> {
    encode_files_result(res)
}
