//! Wiring for the Linux node plugin and its exclusive host state.
mod attachment;
mod device;
mod record;
mod rpc;
mod target;

use crate::{
    blocking::Serial,
    config::{self, Credentials},
    protocol::parse_node_id,
};
use device::Device;
use record::Record;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io,
    path::PathBuf,
};

const MAX_VOLUMES: usize = 32;
const MAX_TARGETS: usize = 16;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerConfig {
    pub socket: PathBuf,
    pub state_directory: PathBuf,
    pub kubelet_root: PathBuf,
    pub node_name: Option<String>,
    pub credentials: Credentials,
}

pub struct Node {
    operations: Serial<State>,
    node_id: String,
}

struct State {
    _ownership: File,
    directory: PathBuf,
    kubelet: PathBuf,
    writer: [u8; 16],
    credentials: Credentials,
    devices: BTreeMap<String, Device>,
    stalled_start: bool,
}

impl Node {
    pub fn open(config: WorkerConfig) -> io::Result<Self> {
        fs::metadata("/dev/ublk-control")?;
        let directory = config.state_directory.canonicalize()?;
        let kubelet = config.kubelet_root.canonicalize()?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(directory.join("node.lock"))?;
        lock.try_lock().map_err(io::Error::other)?;
        let certificate = config::read_file(&config.credentials.certificate, 64 * 1024)
            .map_err(io::Error::other)?;
        let writer = transport::peer_writer_identity(&certificate).map_err(io::Error::other)?;
        let name = config
            .node_name
            .or_else(|| std::env::var("GAMJA_CSI_NODE_NAME").ok())
            .ok_or_else(|| io::Error::other("set CSI node_name or GAMJA_CSI_NODE_NAME"))?;
        let node_id = format!("{name}@{}", config::hex(writer));
        parse_node_id(&node_id).map_err(io::Error::other)?;
        Ok(Self {
            operations: Serial::new(State {
                _ownership: lock,
                directory,
                kubelet,
                writer,
                credentials: config.credentials,
                devices: BTreeMap::new(),
                stalled_start: false,
            }),
            node_id,
        })
    }
}
