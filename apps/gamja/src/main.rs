mod backend;
mod block_rpc;
mod command;
mod control_plane;
mod daemon;
mod maintenance;
mod store;

use std::{env, ffi::OsString, fs::File, io, path::Path, process::ExitCode, str::FromStr};

use model::{CommittedObject, DatasetId, Error, OperationId, Result, UploadRequest};
use storage::{
    Finalization,
    config::{Config, MIB},
};

const USAGE: &str = "Usage:
  gamja check-config
  gamja init <new-directory>
  gamja put <store> <dataset> <operation> <key> <source-file> [expected-generation]
  gamja get <store> <dataset> <key> [offset length]
  gamja head <store> <dataset> <key>
  gamja decision <store> <dataset> <operation>
  gamja abort <store> <dataset> <operation>
  gamja recover <store>
  gamja serve <store> <config.toml>
  gamja stats <store>
  gamja gc <store>
  gamja control-plane <serve|probe|register|place> ...
  gamja native help

IDs and generations are decimal integers. New keys require generation 0 (default).
get streams raw bytes to stdout. Unprefixed commands use the file/reference backend.
Native raw volumes and embedded S3/NFS/auth use `gamja native help`.";

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("gamja: {error}");
            ExitCode::FAILURE
        }
    }
}

fn text(value: &OsString) -> Result<&str> {
    value
        .to_str()
        .ok_or(Error::InvalidArgument("argument must be UTF-8"))
}

fn number<T: FromStr>(value: &OsString) -> Result<T> {
    text(value)?
        .parse()
        .map_err(|_| Error::InvalidArgument("invalid numeric argument"))
}

fn print_object(object: &CommittedObject) {
    println!(
        "dataset={} key={:?} generation={} operation={} bytes={}",
        object.dataset_id.0,
        object.key,
        object.generation,
        object.receipt.operation_id.0,
        object.receipt.logical_bytes
    );
}

fn report_finalization(finalization: &Finalization) {
    if let Finalization::Deferred(error) = finalization {
        eprintln!("Decision is durable; Blob notification deferred: {error}. Run gamja recover.");
    }
}

fn run() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let config = Config::default();
    match args.as_slice() {
        [command, rest @ ..] if command == "control-plane" => control_plane::run(rest)?,
        [command, rest @ ..] if command == "native" => command::native::run(rest)?,
        [command, root, config] if command == "serve" => {
            daemon::run(Path::new(root), Path::new(config))?
        }
        [command, root] if command == "stats" => maintenance::stats(Path::new(root), &config)?,
        [command, root] if command == "gc" => maintenance::collect(Path::new(root), &config)?,
        [command] if command == "--help" || command == "-h" => println!("{USAGE}"),
        [command] if command == "check-config" => {
            config
                .validate()
                .map_err(|error| Error::Backend(Box::new(error)))?;
            println!("Default configuration is valid.");
            println!(
                "Historical planned memory: {} MiB; metadata cache cap: {} MiB.",
                config.memory.total_bytes / MIB,
                config.memory.metadata_cache_bytes / MIB
            );
            println!(
                "This does not meet or enforce the 30 MB idle target. Structural memory work remains."
            );
        }
        [command, root] if command == "init" => {
            store::initialize(Path::new(root), &config)?;
            println!("Initialized v2 store in {}.", Path::new(root).display());
        }
        [command, root, dataset, operation, key, source, rest @ ..]
            if command == "put" && rest.len() <= 1 =>
        {
            let request = UploadRequest {
                dataset_id: DatasetId(number(dataset)?),
                operation_id: OperationId(number(operation)?),
                key: text(key)?.to_owned(),
                expected_generation: rest.first().map(number).transpose()?.unwrap_or(0),
            };
            request.validate()?;
            let mut input = File::open(source)?;
            let storage = store::open(Path::new(root), &config)?;
            let outcome = storage.upload(&request, &mut input)?;
            print_object(&outcome.object);
            report_finalization(&outcome.finalization);
        }
        [command, root, dataset, key, rest @ ..]
            if command == "get" && (rest.is_empty() || rest.len() == 2) =>
        {
            let dataset = DatasetId(number(dataset)?);
            let storage = store::open(Path::new(root), &config)?;
            let key = text(key)?;
            let (offset, length) = if rest.is_empty() {
                (0, storage.head(dataset, key)?.receipt.logical_bytes)
            } else {
                (number(&rest[0])?, number(&rest[1])?)
            };
            storage.read_range(dataset, key, offset, length, &mut io::stdout().lock())?;
        }
        [command, root, dataset, key] if command == "head" => {
            let storage = store::open(Path::new(root), &config)?;
            print_object(&storage.head(DatasetId(number(dataset)?), text(key)?)?);
        }
        [command, root, dataset, operation] if command == "decision" => {
            let storage = store::open(Path::new(root), &config)?;
            println!(
                "{:?}",
                storage.decision(DatasetId(number(dataset)?), OperationId(number(operation)?))?
            );
        }
        [command, root, dataset, operation] if command == "abort" => {
            let storage = store::open(Path::new(root), &config)?;
            let outcome =
                storage.abort(DatasetId(number(dataset)?), OperationId(number(operation)?))?;
            println!("{:?}", outcome.decision);
            report_finalization(&outcome.finalization);
        }
        [command, root] if command == "recover" => {
            let storage = store::open(Path::new(root), &config)?;
            let mut cursor = None;
            let mut scanned = 0;
            loop {
                let batch = storage.reconcile(cursor, 128)?;
                scanned += batch.scanned;
                cursor = batch.next_cursor;
                if batch.scanned == 0 {
                    break;
                }
            }
            println!("Reconciled {scanned} operation decisions; PENDING data remains protected.");
        }
        _ => return Err(Error::InvalidArgument(USAGE)),
    }
    Ok(())
}
