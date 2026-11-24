use super::{Settings, environment, resolve};
use model::{Error, Result};
use std::{ffi::OsString, fs::File, io::Read, path::Path};
impl Settings {
    pub fn read(path: &Path) -> Result<Self> {
        Self::read_with_env(path, std::env::vars_os())
    }
    pub fn from_env() -> Result<Self> {
        Self::from_env_with(std::env::vars_os())
    }
    /// Validate configuration and resolve paths without requiring preformatted/existing devices.
    pub fn check(path: &Path) -> Result<Self> {
        Self::check_with_env(path, std::env::vars_os())
    }
    pub fn check_env() -> Result<Self> {
        Self::check_env_with(std::env::vars_os())
    }
    pub fn read_with_env<I>(path: &Path, environment: I) -> Result<Self>
    where
        I: IntoIterator<Item = (OsString, OsString)>,
    {
        Self::read_source(path, environment, true)
    }
    pub fn check_with_env<I>(path: &Path, environment: I) -> Result<Self>
    where
        I: IntoIterator<Item = (OsString, OsString)>,
    {
        Self::read_source(path, environment, false)
    }
    pub fn from_env_with<I>(environment: I) -> Result<Self>
    where
        I: IntoIterator<Item = (OsString, OsString)>,
    {
        Self::load(
            serde_json::json!({}),
            environment,
            0,
            &std::env::current_dir()?,
            true,
        )
    }
    pub fn check_env_with<I>(environment: I) -> Result<Self>
    where
        I: IntoIterator<Item = (OsString, OsString)>,
    {
        Self::load(
            serde_json::json!({}),
            environment,
            0,
            &std::env::current_dir()?,
            false,
        )
    }
    fn read_source<I>(path: &Path, environment: I, require_devices: bool) -> Result<Self>
    where
        I: IntoIterator<Item = (OsString, OsString)>,
    {
        let mut source = String::new();
        File::open(path)?
            .take(environment::MAX_BYTES as u64 + 1)
            .read_to_string(&mut source)
            .map_err(|_| {
                Error::InvalidArgument("native configuration must be bounded UTF8 TOML")
            })?;
        if source.len() > environment::MAX_BYTES {
            return Err(Error::InvalidArgument("native configuration exceeds256KiB"));
        }
        let value: toml::Value = toml::from_str(&source)
            .map_err(|_| Error::InvalidArgument("invalid native TOML configuration"))?;
        let value = serde_json::to_value(value)
            .map_err(|_| Error::InvalidArgument("invalid native configuration types"))?;
        let canonical = path.canonicalize()?;
        let base = canonical.parent().ok_or(Error::InvalidArgument(
            "configuration has no parent directory",
        ))?;
        Self::load(value, environment, source.len(), base, require_devices)
    }
    fn load<I>(
        mut value: serde_json::Value,
        environment: I,
        bytes: usize,
        base: &Path,
        require_devices: bool,
    ) -> Result<Self>
    where
        I: IntoIterator<Item = (OsString, OsString)>,
    {
        environment::apply(&mut value, environment, bytes)?;
        let mut settings: Self = serde_json::from_value(value).map_err(|_| {
            Error::InvalidArgument("invalid or unknown native configuration field/type")
        })?;
        for device in &mut settings.devices {
            *device = resolve(base, device);
            if require_devices && device.exists() {
                *device = device.canonicalize()?;
            }
        }
        if let Some(path) = &mut settings.approval_directory
            && !path.as_os_str().is_empty()
        {
            *path = resolve(base, path);
        }
        settings.control_socket = resolve(base, &settings.control_socket);
        if let Some(path) = &mut settings.control_plane {
            *path = resolve(base, path);
        }
        if let Some(path) = &mut settings.console.upload_work_directory {
            *path = resolve(base, path);
        }
        for candidate in &mut settings.console.join_candidates {
            *candidate = resolve(base, candidate);
        }
        if let Some(s3) = &mut settings.s3 {
            s3.work_directory = resolve(base, &s3.work_directory);
        }
        if let Some(block) = &mut settings.block {
            block.token_file = resolve(base, &block.token_file);
            if let Some(security) = &mut block.security {
                security.resolve_paths(base);
            }
            if let Some(target) = &mut block.relocation_target {
                target.resolve_paths(base);
            }
        }
        let block_pool = settings
            .block
            .as_mut()
            .and_then(|block| block.pool.as_mut());
        let nfs_pool = settings.nfs.as_mut().and_then(|nfs| nfs.pool.as_mut());
        for placement in block_pool.into_iter().chain(nfs_pool) {
            for path in &mut placement.devices {
                *path = resolve(base, path);
                if require_devices {
                    *path = path.canonicalize()?;
                }
            }
            if let Some(path) = &mut placement.approval_directory
                && !path.as_os_str().is_empty()
            {
                *path = resolve(base, path);
            }
        }
        if let Some(routing) = &mut settings.object_routing {
            routing.resolve_paths(base);
        }
        if let Some(registry) = &mut settings.registry {
            registry.work_directory = resolve(base, &registry.work_directory);
        }
        if let Some(replication) = &mut settings.replication {
            replication.resolve_paths(base);
        }
        for mapping in &mut settings.auth.mapping_files {
            *mapping = resolve(base, mapping);
        }
        settings.resolve_endpoints()?;
        settings.validate()?;
        if require_devices && settings.devices.iter().any(|p| !p.exists()) {
            settings.member_devices()?;
        }
        Ok(settings)
    }
}
