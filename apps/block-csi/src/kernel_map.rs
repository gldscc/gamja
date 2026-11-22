//! Fixed-layout handoff of a controller grant to the Linux block data path.
use crate::config;
pub use crate::protocol::PublishGrant;
use contracts::block::{Attachment, MAX_BLOCK_IO_BYTES, SECTOR_BYTES, VolumeId};
use model::{Error, Result};
use std::net::SocketAddr;

const MAGIC: &[u8; 8] = b"GJBLKMAP";
const VERSION: u16 = 1;
const HEADER_BYTES: usize = 88;
const ROUTE_BYTES: usize = 56;

/// Serialize the published stripe order. The attachment and map epochs come from the grant.
/// The transport authenticates connections to these endpoints separately.
pub fn encode(
    grant: &PublishGrant,
    volume: VolumeId,
    writer: [u8; 16],
    max_io_bytes: u32,
) -> Result<Vec<u8>> {
    let attachment = Attachment {
        generation: grant.generation,
        writer,
    };
    attachment.validate()?;
    let (layout, map_epoch) = grant.placement(volume)?;
    if max_io_bytes == 0
        || max_io_bytes as usize > MAX_BLOCK_IO_BYTES
        || !(max_io_bytes as usize).is_multiple_of(SECTOR_BYTES)
    {
        return Err(Error::InvalidArgument(
            "invalid kernel Block transfer limit",
        ));
    }

    let mut bytes = Vec::with_capacity(HEADER_BYTES + ROUTE_BYTES * grant.routes.len());
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&VERSION.to_le_bytes());
    bytes.extend_from_slice(&[0; 2]);
    bytes.extend_from_slice(&(grant.routes.len() as u16).to_le_bytes());
    bytes.extend_from_slice(&[0; 2]);
    bytes.extend_from_slice(&map_epoch.to_le_bytes());
    bytes.extend_from_slice(&attachment.generation.to_le_bytes());
    bytes.extend_from_slice(&layout.size().to_le_bytes());
    bytes.extend_from_slice(&layout.stripe_bytes().to_le_bytes());
    bytes.extend_from_slice(&volume.0);
    bytes.extend_from_slice(&attachment.writer);
    bytes.extend_from_slice(&max_io_bytes.to_le_bytes());
    bytes.extend_from_slice(&[0; 4]);

    for route in &grant.routes {
        let (family, address, scope, flow) = match route.address {
            SocketAddr::V4(endpoint) => {
                let mut address = [0; 16];
                address[..4].copy_from_slice(&endpoint.ip().octets());
                (4, address, 0, 0)
            }
            SocketAddr::V6(endpoint) => (
                6,
                endpoint.ip().octets(),
                endpoint.scope_id(),
                endpoint.flowinfo(),
            ),
        };
        bytes.extend_from_slice(&route.shard.to_le_bytes());
        bytes.extend_from_slice(&route.address.port().to_le_bytes());
        bytes.extend_from_slice(&[family, 0]);
        bytes.extend_from_slice(&route.epoch.to_le_bytes());
        bytes.extend_from_slice(&address);
        bytes.extend_from_slice(&config::identity(&route.pool)?);
        bytes.extend_from_slice(&scope.to_le_bytes());
        bytes.extend_from_slice(&flow.to_le_bytes());
    }
    Ok(bytes)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::config::Route;
    use std::{
        fs,
        io::Write,
        net::SocketAddrV6,
        path::Path,
        process::{Command, Stdio},
    };

    #[test]
    fn kernel_decoder_matches_published_placement_and_relocated_lane() {
        let directory = tempfile::tempdir().unwrap();
        let check = directory.path().join("map-check");
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let driver = workspace.join("drivers/block");
        assert!(
            Command::new("cc")
                .args(["-std=c11", "-Wall", "-Wextra", "-Werror", "-o"])
                .arg(&check)
                .arg(driver.join("map.c"))
                .arg("-I")
                .arg(&driver)
                .arg(workspace.join("dev/benchmarks/block-csi/kernel-map/map_check.c"))
                .status()
                .unwrap()
                .success()
        );

        let path = directory.path().join("map");
        let original = directory.path().join("original");
        let volume = VolumeId([0x21; 16]);
        let writer = [0x39; 16];
        let max_transfer = 3 * SECTOR_BYTES as u32;
        let stripe = config::STRIPE_BYTES;
        for routes in [2, 4, 8, 64] {
            let mut grant = PublishGrant {
                bytes: stripe * (routes + 2) + SECTOR_BYTES as u64,
                generation: 5,
                routes: (0..routes)
                    .map(|lane| Route {
                        shard: (100 - lane) as u32,
                        epoch: lane + 1,
                        pool: format!("{:032x}", lane + 1),
                        address: ([127, 0, 0, 1], 4000 + lane as u16).into(),
                    })
                    .collect(),
            };
            fs::write(
                &original,
                encode(&grant, volume, writer, max_transfer).unwrap(),
            )
            .unwrap();
            for moved in [false, true] {
                if moved {
                    grant.routes[1].epoch += 1;
                    grant.routes[1].pool = format!("{:032x}", 500);
                    grant.routes[1].address =
                        SocketAddrV6::new("fe80::12".parse().unwrap(), 9123, 3, 7).into();
                }
                let (layout, epoch) = grant.placement(volume).unwrap();
                fs::write(&path, encode(&grant, volume, writer, max_transfer).unwrap()).unwrap();
                let mut process = Command::new(&check)
                    .arg(&path)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                let mut input = process.stdin.take().unwrap();
                let io = [
                    (0, layout.size() as usize),
                    (stripe - SECTOR_BYTES as u64, 2 * SECTOR_BYTES),
                    (layout.size() - SECTOR_BYTES as u64, SECTOR_BYTES),
                ];
                for (offset, len) in io {
                    writeln!(input, "{offset} {len}").unwrap();
                }
                writeln!(input, "{} {}", layout.size(), SECTOR_BYTES).unwrap();
                writeln!(input, "1 {SECTOR_BYTES}").unwrap();
                drop(input);
                let output = process.wait_with_output().unwrap();
                assert!(output.status.success());
                let parsed = String::from_utf8(output.stdout).unwrap();
                let mut lines = parsed.lines();
                assert_eq!(lines.next().unwrap(), format!("{epoch} 5 {routes}"));
                for route in &grant.routes {
                    let address = match route.address {
                        SocketAddr::V4(endpoint) => {
                            let [a, b, c, d] = endpoint.ip().octets();
                            format!("4 0 0 {a} {b} {c} {d}{}", " 0".repeat(12))
                        }
                        SocketAddr::V6(endpoint) => {
                            let octets = endpoint
                                .ip()
                                .octets()
                                .map(|byte| byte.to_string())
                                .join(" ");
                            format!("6 {} {} {octets}", endpoint.scope_id(), endpoint.flowinfo())
                        }
                    };
                    assert_eq!(
                        lines.next().unwrap(),
                        format!(
                            "{} {} {} {address}",
                            route.shard,
                            route.epoch,
                            route.address.port()
                        )
                    );
                }
                for (offset, len) in io {
                    for span in layout
                        .segments_with_limit(offset, len, max_transfer as usize)
                        .unwrap()
                    {
                        assert_eq!(
                            lines.next().unwrap(),
                            format!("{} {} {}", span.shard.0, span.offset, span.len)
                        );
                    }
                }
                assert_eq!(lines.next(), Some("invalid"));
                assert_eq!(lines.next(), Some("invalid"));
                assert_eq!(lines.next(), None);
            }

            assert!(
                Command::new(&check)
                    .args([&original, &path])
                    .status()
                    .unwrap()
                    .success()
            );
            assert_eq!(
                Command::new(&check)
                    .args([&path, &original])
                    .status()
                    .unwrap()
                    .code(),
                Some(4)
            );
            fs::write(
                &path,
                encode(&grant, volume, [0x40; 16], max_transfer).unwrap(),
            )
            .unwrap();
            assert_eq!(
                Command::new(&check)
                    .args([&original, &path])
                    .status()
                    .unwrap()
                    .code(),
                Some(4)
            );

            grant.routes[0].address = ([127, 0, 0, 1], 5001).into();
            fs::write(&path, encode(&grant, volume, writer, max_transfer).unwrap()).unwrap();
            assert_eq!(
                Command::new(&check)
                    .args([&original, &path])
                    .status()
                    .unwrap()
                    .code(),
                Some(4)
            );

            let mut damaged = encode(&grant, volume, writer, max_transfer).unwrap();
            damaged[HEADER_BYTES + 6] = 0;
            fs::write(&path, damaged).unwrap();
            assert_eq!(
                Command::new(&check).arg(&path).status().unwrap().code(),
                Some(2)
            );
        }
    }
}
