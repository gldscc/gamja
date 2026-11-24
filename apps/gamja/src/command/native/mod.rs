//! Embedded-owner commands. Opening an active volume fails its exclusive ownership lock.
mod block;
mod drain_plan;
mod objects;
mod probe;
mod volume;

use crate::{daemon::native, number, text};
use model::{Error, Result};
use std::{ffi::OsString, path::Path};

const USAGE: &str = "Usage:
  gamja native create-image <NEW-image> <capacity-bytes> [--approval-directory <DIR>]
  gamja native freeze-object-owner <config.toml> <expected-epoch>
  gamja native prepare-object-owner-copy <config.toml> <expected-epoch> <NEW-directory>
  gamja native transfer-object-owner <frozen-source.toml> <prepared-destination.toml>
  gamja native authorize-object-owner-transfer <frozen-source.toml> <prepared.json> <next-epoch> <signing-key.pem>
  gamja native activate-object-owner-transfer <prepared-destination.toml> <authorization.json>
  gamja native verify-object-owner-transfer <candidate-gateway.toml> <dataset> <shard> <authorization.json> <source-public.pem>
  gamja native publish-object-owner-transfer <gateway-socket> <candidate-gateway.toml> <dataset> <shard> <authorization.json> <source-public.pem>
  gamja native rebase-object-owner-copy <prepared-destination.toml>
  gamja native format-device <Linux-block-device> --approval-directory <DIR> --destroy-existing-data [--require-blank-device]
  gamja native inspect-devices <config.toml>
  gamja native inspect-stripes <config.toml>
  gamja native plan-placement <inventory.json>
  gamja native plan-quorum <inventory.json>
  gamja native plan-stripe <inventory.json>
  gamja native execute-cold-moves <inventory.json> <approval.json>
  gamja native execute-placement <inventory.json> <approval.json>
  gamja native activate-object-range <gateway-socket> <candidate-gateway.toml> <placement.json>
  gamja native retire-s3-endpoint <gateway-socket> <ip:port>
  gamja native move-files-pool <current.toml> <candidate.toml>
  gamja native serve [config.toml] [handoff-token-128hex]
  gamja native check-config [config.toml]
  gamja native probe <http://127.0.0.1:9090/readyz>
  gamja native control <socket> status|nfs-pairing|nfs-batching|frame-reads|replication-status|reconcile|drain|handoff|restart
  gamja native control <socket> seal-segment <segment-32hex> <source-file>
  gamja native control <socket> commit-metrics [phase]
  gamja native replace-device <config.toml> <device-id> <approved-target> [new-image-capacity]
  gamja native remove-device <config.toml> <device-id>
  gamja native operation-status <socket>
  gamja native info <config.toml>
  gamja native gc <config.toml> [max-mark-pages] [relocate-below-percent]
  gamja native gc-physical <config.toml> [--repack-index]
  gamja native put <config.toml> <dataset> <key> <source-file>
  gamja native get <config.toml> <dataset> <key> [offset length]
  gamja native head <config.toml> <dataset> <key>
  gamja native list <config.toml> <dataset> <prefix> [after-key]
  gamja native delete <config.toml> <dataset> <key>
  gamja native rename <config.toml> <dataset> <source> <target>
  gamja native join-image <config.toml> <NEW-image> <capacity-bytes>
  gamja native join-device <config.toml> <Linux-block-device> --destroy-existing-data
  gamja native grow-image <config.toml> <device-id> <capacity-bytes>
  gamja native grow-device <config.toml> <device-id>
  gamja native block help

Serve opens existing volumes only. Control drain stops the owner before offline operations.
After join, add the returned local path to devices in the configuration before reopening.
Offline object commands access the object namespace; shared NFS datasets use the daemon.
Raw device formatting/join is destructive and requires the explicit flag.";

pub fn run(args: &[OsString]) -> Result<()> {
    match args {
        [] => println!("{USAGE}"),
        [command] if command == "help" || command == "--help" => println!("{USAGE}"),
        [command, rest @ ..] if command == "block" => block::run(rest)?,
        [command] if command == "serve" => native::run_env(None)?,
        [command] if command == "check-config" => {
            native::Settings::check_env()?;
            println!("Native configuration is valid; no device was opened or formatted.");
        }
        [command, configuration] if command == "check-config" => {
            native::Settings::check(Path::new(configuration))?;
            println!("Native configuration is valid; no device was opened or formatted.");
        }
        [command, inventory] if command == "plan-placement" => {
            println!("{}", native::plan_placement(Path::new(inventory))?);
        }
        [command, inventory] if command == "plan-quorum" => {
            println!("{}", native::plan_quorum(Path::new(inventory))?);
        }
        [command, inventory] if command == "plan-stripe" => {
            println!("{}", native::plan_stripe(Path::new(inventory))?);
        }
        [command, configuration] if command == "inspect-stripes" => {
            println!("{}", native::inspect_stripes(Path::new(configuration))?);
        }
        [command, inventory, approval]
            if command == "execute-cold-moves" || command == "execute-placement" =>
        {
            drain_plan::execute(
                Path::new(inventory),
                Path::new(approval),
                command == "execute-placement",
            )?;
        }
        [command, socket, address] if command == "retire-s3-endpoint" => {
            let address = text(address)?
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid object endpoint"))?;
            let reply = native::control(
                Path::new(socket),
                &native::ControlRequest::RetireObjectEndpoint { address },
            )?;
            if !reply.ok {
                return Err(Error::Conflict(reply.error.unwrap_or_default()));
            }
        }
        [command, socket, candidate, placement] if command == "activate-object-range" => {
            let reply = native::control(
                Path::new(socket),
                &native::ControlRequest::ActivateObjectRange {
                    candidate: std::path::absolute(candidate)?,
                    placement: std::path::absolute(placement)?,
                },
            )?;
            if !reply.ok {
                return Err(Error::Conflict(reply.error.unwrap_or_default()));
            }
        }
        [command, current, candidate] if command == "move-files-pool" => {
            native::move_files_pool(Path::new(current), Path::new(candidate))?;
        }
        [command, url] if command == "probe" => probe::run(text(url)?)?,
        [command, configuration, epoch] if command == "freeze-object-owner" => {
            println!(
                "{}",
                native::freeze_object_owner(Path::new(configuration), number(epoch)?)?
            );
        }
        [command, configuration, epoch, destination] if command == "prepare-object-owner-copy" => {
            println!(
                "{}",
                native::prepare_object_owner_copy(
                    Path::new(configuration),
                    number(epoch)?,
                    Path::new(destination),
                )?
            );
        }
        [command, source, destination] if command == "transfer-object-owner" => {
            println!(
                "{}",
                native::transfer_object_owner(Path::new(source), Path::new(destination))?
            );
        }
        [command, config, prepared, epoch, key] if command == "authorize-object-owner-transfer" => {
            println!(
                "{}",
                native::authorize_object_owner_transfer(
                    Path::new(config),
                    Path::new(prepared),
                    number(epoch)?,
                    Path::new(key)
                )?
            );
        }
        [command, config, authorization] if command == "activate-object-owner-transfer" => {
            println!(
                "{}",
                native::activate_object_owner_transfer(
                    Path::new(config),
                    Path::new(authorization)
                )?
            );
        }
        [command, config, dataset, shard, authorization, public_key]
            if command == "verify-object-owner-transfer" =>
        {
            println!(
                "{}",
                native::verify_object_owner_transfer(
                    Path::new(config),
                    number(dataset)?,
                    number(shard)?,
                    Path::new(authorization),
                    Path::new(public_key)
                )?
            );
        }
        [
            command,
            socket,
            config,
            dataset,
            shard,
            authorization,
            public_key,
        ] if command == "publish-object-owner-transfer" => {
            let reply = native::control(
                Path::new(socket),
                &native::ControlRequest::PublishObjectOwner(native::ObjectRouteChange {
                    candidate: std::path::absolute(config)?,
                    dataset: number(dataset)?,
                    shard: number(shard)?,
                    authorization: std::path::absolute(authorization)?,
                    source_public_key: std::path::absolute(public_key)?,
                    expected: None,
                }),
            )?;
            if !reply.ok {
                return Err(Error::Conflict(reply.error.unwrap_or_default()));
            }
        }
        [command, config] if command == "rebase-object-owner-copy" => {
            native::rebase_object_owner_copy(Path::new(config))?;
        }
        [command, configuration, rest @ ..] if command == "serve" && rest.len() <= 1 => {
            let token = rest
                .first()
                .map(|value| handoff(text(value)?))
                .transpose()?;
            native::run(Path::new(configuration), token)?;
        }
        [command, socket] if command == "operation-status" => {
            println!("{}", native::operation_status(Path::new(socket))?);
        }
        [command, configuration, device, target, rest @ ..]
            if command == "replace-device" && rest.len() <= 1 =>
        {
            let settings = native::Settings::read(Path::new(configuration))?;
            let request = native::ControlRequest::ReplaceDevice {
                device: number(device)?,
                target: if Path::new(target).is_absolute() {
                    target.into()
                } else {
                    std::env::current_dir()?.join(target)
                },
                image_capacity: rest.first().map(number).transpose()?,
            };
            let reply = native::control(&settings.control_socket, &request)?;
            if !reply.ok {
                return Err(Error::ResourceExhausted(reply.error.unwrap_or_default()));
            }
            println!(
                "{}",
                serde_json::to_string(&reply).map_err(|e| Error::Backend(Box::new(e)))?
            );
        }
        [command, configuration, device] if command == "remove-device" => {
            let settings = native::Settings::read(Path::new(configuration))?;
            let reply = native::control(
                &settings.control_socket,
                &native::ControlRequest::RemoveDevice {
                    device: number(device)?,
                },
            )?;
            if !reply.ok {
                return Err(Error::ResourceExhausted(reply.error.unwrap_or_default()));
            }
            println!(
                "{}",
                serde_json::to_string(&reply).map_err(|e| Error::Backend(Box::new(e)))?
            );
        }
        [command, socket, action, phase] if command == "control" && action == "commit-metrics" => {
            let phase = native::control::CommitMetricPhase::parse(text(phase)?)
                .ok_or(Error::InvalidArgument("unknown commit metric phase"))?;
            let reply = native::control(
                Path::new(socket),
                &native::ControlRequest::CommitMetrics { phase },
            )?;
            println!(
                "{}",
                serde_json::to_string(&reply).map_err(|e| Error::Backend(Box::new(e)))?
            );
        }
        [command, socket, action, segment, source]
            if command == "control" && action == "seal-segment" =>
        {
            let segment = contracts::replication::SegmentId::from_hex(text(segment)?)?;
            let reply = native::control(
                Path::new(socket),
                &native::ControlRequest::SealSegment {
                    segment,
                    source: std::path::absolute(source)?,
                    scheme: None,
                },
            )?;
            println!(
                "{}",
                serde_json::to_string(&reply).map_err(|e| Error::Backend(Box::new(e)))?
            );
            if !reply.ok {
                return Err(Error::ResourceExhausted(reply.error.unwrap_or_else(|| {
                    "owner did not complete segment sealing".into()
                })));
            }
        }
        [command, socket, action] if command == "control" => {
            let request = match text(action)? {
                "status" => native::ControlRequest::Status,
                "nfs-pairing" => native::ControlRequest::NfsPairing,
                "nfs-batching" => native::ControlRequest::NfsBatching,
                "frame-reads" => native::ControlRequest::FrameReads,
                "replication-status" => native::ControlRequest::ReplicationStatus,
                "reconcile" => native::ControlRequest::TriggerReconcile,
                "commit-metrics" => native::ControlRequest::CommitMetrics {
                    phase: Default::default(),
                },
                "drain" => native::ControlRequest::Drain,
                "handoff" => native::ControlRequest::Handoff,
                "restart" => native::ControlRequest::Restart,
                _ => return Err(Error::InvalidArgument(USAGE)),
            };
            let reply = native::control(Path::new(socket), &request)?;
            println!(
                "{}",
                serde_json::to_string(&reply).map_err(|e| Error::Backend(Box::new(e)))?
            );
            if !reply.ok {
                return Err(Error::ResourceExhausted(
                    "owner did not complete the requested operation".into(),
                ));
            }
        }
        [command, ..] if volume::handles(text(command)?) => volume::run(args)?,
        _ => objects::run(args)?,
    }
    Ok(())
}

fn open(configuration: &OsString) -> Result<pool::OfflinePool> {
    let settings = native::Settings::read(Path::new(configuration))?;
    pool::OfflinePool::open(
        &settings.recovered_members()?,
        settings.approval_directory.as_deref(),
        settings.limits()?,
    )
}

fn open_maintenance(configuration: &OsString) -> Result<pool::OfflinePool> {
    let settings = native::Settings::read(Path::new(configuration))?;
    pool::OfflinePool::open_for_maintenance(
        &settings.recovered_members()?,
        settings.approval_directory.as_deref(),
        settings.limits()?,
    )
}

fn handoff(value: &str) -> Result<nfs::HandoffToken> {
    if value.len() != 128 || !value.is_ascii() {
        return Err(Error::InvalidArgument(
            "handoff token must be 128 hex characters",
        ));
    }
    let mut bytes = [0; 64];
    for (target, offset) in bytes.iter_mut().zip((0..128).step_by(2)) {
        *target = u8::from_str_radix(&value[offset..offset + 2], 16)
            .map_err(|_| Error::InvalidArgument("invalid handoff token hex"))?;
    }
    nfs::HandoffToken::decode(&bytes).map_err(Error::Io)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn token_rejects_length_unicode_and_nonhex() {
        for value in [
            String::new(),
            "a".repeat(127),
            "é".repeat(64),
            "g".repeat(128),
        ] {
            assert!(handoff(&value).is_err());
        }
    }

    #[test]
    fn create_image_creates_canonical_pool_and_rejects_extra_format_flags() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("pool.img");
        let mut args = vec![
            OsString::from("create-image"),
            path.as_os_str().to_owned(),
            OsString::from((64u64 << 20).to_string()),
            OsString::from("--banked-witnesses"),
        ];
        assert!(matches!(volume::run(&args), Err(Error::InvalidArgument(_))));
        assert!(!path.exists());
        args.pop();
        volume::run(&args)?;
        drop(pool::Pool::open(&[path], ::volume::Limits::default())?);

        // Explicit --approval-directory on create-image requires an absolute dir outside /dev.
        let explicit_img = dir.path().join("explicit.img");
        let explicit_dir = dir.path().join("approval");
        assert!(matches!(
            volume::run(&[
                OsString::from("create-image"),
                explicit_img.as_os_str().to_owned(),
                OsString::from((64u64 << 20).to_string()),
                OsString::from("--approval-directory"),
                OsString::from("relative/approval"),
            ]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(!explicit_img.exists());
        volume::run(&[
            OsString::from("create-image"),
            explicit_img.as_os_str().to_owned(),
            OsString::from((64u64 << 20).to_string()),
            OsString::from("--approval-directory"),
            explicit_dir.as_os_str().to_owned(),
        ])?;
        assert!(
            pool::OfflinePool::open(
                std::slice::from_ref(&explicit_img),
                None,
                ::volume::Limits::default()
            )
            .is_err()
        );
        drop(pool::OfflinePool::open(
            &[explicit_img],
            Some(&explicit_dir),
            ::volume::Limits::default(),
        )?);

        // format-device fails closed without --approval-directory or with /dev / relative paths.
        assert!(matches!(
            volume::run(&[
                OsString::from("format-device"),
                OsString::from("/dev/null"),
                OsString::from("--destroy-existing-data"),
            ]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            volume::run(&[
                OsString::from("format-device"),
                OsString::from("/dev/null"),
                OsString::from("--approval-directory"),
                OsString::from("/dev/approval"),
                OsString::from("--destroy-existing-data"),
            ]),
            Err(Error::InvalidArgument(_))
        ));
        Ok(())
    }

    #[test]
    fn native_gc_reopens_the_shared_approval_format() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = [dir.path().join("pool.img")];
        let limits = ::volume::Limits::default();
        let pool = pool::Pool::create_image(&paths[0], 256 << 20, limits.clone())?;
        let id = pool.id();
        drop(pool);
        let settings = dir.path().join("native.toml");
        std::fs::write(
            &settings,
            concat!(
                "devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\n",
                "[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1\"\n",
                "allow_insecure_loopback=true\n",
            ),
        )?;
        volume::run(&[OsString::from("gc"), settings.into_os_string()])?;
        assert_eq!(
            pool::Pool::open_shared::<(), 1>(&paths, None, limits)?.id(),
            id
        );
        Ok(())
    }
}
