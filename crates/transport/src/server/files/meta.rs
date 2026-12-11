//! Metadata, namespace, property, and tree RPC handlers for `/v1/files`.

use crate::{
    server::{ResponseBody, ServerState, dispatch::RpcRequest, work},
    wire::{Decoder, files as files_wire},
};
use contracts::files::{FilesPort, MAX_DIR_PAGE_LIMIT};
use hyper::Response;
use model::{Error, Result, io::Class};
use std::sync::{Arc, atomic::AtomicBool};

pub(in crate::server) async fn call(
    request: RpcRequest,
    port: Arc<dyn FilesPort>,
    lease: Option<Box<dyn Send + Sync>>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let principal = match crate::server::extract_caller_principal(request.headers()) {
        Ok(p) => p,
        Err(e) => return crate::server::reply_error(e),
    };
    work::message_class(request.into_body(), state, Class::Nfs, move |bytes| {
        contracts::shield::with_optional_caller_principal(principal.as_deref(), || {
            let _lease = lease;
            dispatch(port.as_ref(), bytes)
        })
    })
    .await
}

pub(super) fn dispatch(port: &dyn FilesPort, bytes: &[u8]) -> Result<Vec<u8>> {
    let (cmd, d) = Decoder::request(bytes)?;
    match cmd {
        files_wire::CMD_GETATTR
        | files_wire::CMD_PARENT
        | files_wire::CMD_READLINK
        | files_wire::CMD_OPEN
        | files_wire::CMD_CLOSE
        | files_wire::CMD_PROPERTIES_GET => dispatch_inode_op(port, cmd, d),
        files_wire::CMD_LOOKUP
        | files_wire::CMD_READDIR
        | files_wire::CMD_CREATE
        | files_wire::CMD_REMOVE
        | files_wire::CMD_RENAME
        | files_wire::CMD_LINK => dispatch_directory_op(port, cmd, d),
        files_wire::CMD_EXPORT_INFO
        | files_wire::CMD_SETATTR
        | files_wire::CMD_COMMIT
        | files_wire::CMD_PROPERTIES_PATCH
        | files_wire::CMD_TREE_COPY_MOVE => dispatch_meta_and_tree_op(port, cmd, d),
        _ => Err(Error::InvalidArgument("unknown files RPC command".into())),
    }
}

fn dispatch_inode_op(port: &dyn FilesPort, cmd: u8, mut d: Decoder<'_>) -> Result<Vec<u8>> {
    let inode = d.u64()?;
    d.finish()?;
    match cmd {
        files_wire::CMD_GETATTR => files_wire::encode_files_result(port.getattr(inode)),
        files_wire::CMD_PARENT => files_wire::encode_files_result(port.parent(inode)),
        files_wire::CMD_READLINK => files_wire::encode_files_result(port.readlink(inode)),
        files_wire::CMD_OPEN => files_wire::encode_files_result(port.open(inode)),
        files_wire::CMD_CLOSE => files_wire::encode_files_result(port.close(inode)),
        files_wire::CMD_PROPERTIES_GET => {
            files_wire::encode_files_result(port.properties_get(inode))
        }
        _ => unreachable!(),
    }
}

fn dispatch_directory_op(port: &dyn FilesPort, cmd: u8, mut d: Decoder<'_>) -> Result<Vec<u8>> {
    match cmd {
        files_wire::CMD_LOOKUP => {
            let req: files_wire::LookupReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.lookup(req.directory, &req.name))
        }
        files_wire::CMD_READDIR => {
            let req: files_wire::ReaddirReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            if req.limit == 0 || req.limit > MAX_DIR_PAGE_LIMIT {
                return Err(Error::InvalidArgument("invalid files readdir limit".into()));
            }
            if let Some(after_cookie) = req.after_cookie {
                let page = if req.include_attrs {
                    port.readdir_plus(req.directory, after_cookie, req.limit)
                } else {
                    port.readdir(req.directory, after_cookie, req.limit)
                };
                files_wire::encode_files_result(page)
            } else {
                files_wire::encode_files_result(port.readdir_names(
                    req.directory,
                    req.after_name.as_deref(),
                    req.limit,
                ))
            }
        }
        files_wire::CMD_CREATE => {
            let req: files_wire::CreateReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.create(
                req.directory,
                &req.name,
                req.kind,
                &req.attributes,
                req.exclusive_verifier,
            ))
        }
        files_wire::CMD_REMOVE => {
            let req: files_wire::RemoveReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            let res = match req.condition {
                None => port.remove(req.directory, &req.name),
                Some(cond) => port.remove_checked(req.directory, &req.name, cond),
            };
            files_wire::encode_files_result(res)
        }
        files_wire::CMD_RENAME => {
            let req: files_wire::RenameReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            let res = match req.conditions {
                None => port.rename(
                    req.source_directory,
                    &req.source,
                    req.target_directory,
                    &req.target,
                ),
                Some((src_cond, dst_cond)) => port.rename_checked(
                    req.source_directory,
                    &req.source,
                    req.target_directory,
                    &req.target,
                    src_cond,
                    dst_cond,
                ),
            };
            files_wire::encode_files_result(res)
        }
        files_wire::CMD_LINK => {
            let req: files_wire::LinkReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.link(req.inode, req.directory, &req.name))
        }
        _ => unreachable!(),
    }
}

fn dispatch_meta_and_tree_op(port: &dyn FilesPort, cmd: u8, mut d: Decoder<'_>) -> Result<Vec<u8>> {
    match cmd {
        files_wire::CMD_EXPORT_INFO => {
            d.finish()?;
            files_wire::encode_files_result(port.export_info())
        }
        files_wire::CMD_SETATTR => {
            let req: files_wire::SetattrReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.setattr(req.inode, &req.attributes))
        }
        files_wire::CMD_COMMIT => {
            let req: files_wire::CommitReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.commit(req.inode, req.offset, req.count))
        }
        files_wire::CMD_PROPERTIES_PATCH => {
            let req: files_wire::PropertiesPatchReq<'static> =
                files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            files_wire::encode_files_result(port.properties_patch(
                req.parent,
                req.name.as_ref(),
                req.condition,
                req.changes.as_ref(),
            ))
        }
        files_wire::CMD_TREE_COPY_MOVE => {
            let req: files_wire::TreeOpReq = files_wire::decode_json_payload(&mut d)?;
            d.finish()?;
            dispatch_tree_op(port, req)
        }
        _ => unreachable!(),
    }
}

fn dispatch_tree_op(port: &dyn FilesPort, req: files_wire::TreeOpReq) -> Result<Vec<u8>> {
    match req {
        files_wire::TreeOpReq::TreeEpoch => files_wire::encode_files_result(port.tree_epoch()),
        files_wire::TreeOpReq::TreeEdit(edit) => {
            let cancel = AtomicBool::new(false);
            files_wire::encode_files_result(port.tree_edit(&edit, &cancel))
        }
        files_wire::TreeOpReq::MetadataForVersion {
            inode,
            generation,
            change,
        } => {
            let res = port
                .metadata_for_version(inode, generation, change)
                .map(|(digest, metadata)| files_wire::MetadataForVersionReply { digest, metadata });
            files_wire::encode_files_result(res)
        }
    }
}
