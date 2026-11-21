#![forbid(unsafe_code)]

mod blocking;
mod credentials;
mod protocol;

pub mod config;
pub mod controller;
pub mod failover;
#[cfg(target_os = "linux")]
pub mod node;

pub mod csi {
    tonic::include_proto!("csi.v1");
}

pub const DRIVER: &str = "block.gamja.io";
