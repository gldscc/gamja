//! OS-enforced isolation for the sandbox worker and its direct integration probes.

use super::SandboxWorkerSpec;
use std::{io, path::Path, process::Command};

impl SandboxWorkerSpec {
    /// Build the isolated command. Missing runtimes or rejected policies fail at spawn or handshake.
    pub fn command(&self) -> io::Result<Command> {
        let program = self.program.canonicalize()?;
        let mut command = self.isolate(&program)?;
        command
            .args(&self.args)
            .env_clear()
            .envs(self.extra_env.iter().cloned());
        Ok(command)
    }

    #[cfg(target_os = "linux")]
    fn isolate(&self, program: &Path) -> io::Result<Command> {
        let mut command = Command::new("/usr/bin/bwrap");
        let mounts = ["/usr", "/lib", "/lib64", "/bin"];
        for denied in &self.denied_read_paths {
            let canonical = denied.canonicalize()?;
            if mounts.iter().any(|mount| canonical.starts_with(mount))
                || program.starts_with(&canonical)
            {
                return Err(io::Error::other(
                    "sandbox system mount overlaps a gateway secret path",
                ));
            }
        }
        command.args([
            "--unshare-user",
            "--disable-userns",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-pid",
            "--as-pid-1",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--chdir",
            "/tmp",
        ]);
        for mount in mounts {
            command.args(["--ro-bind-try", mount, mount]);
        }
        command
            .arg("--ro-bind")
            .arg(program)
            .args(["/sandbox-worker", "--", "/sandbox-worker"]);
        Ok(command)
    }

    #[cfg(target_os = "macos")]
    fn isolate(&self, program: &Path) -> io::Result<Command> {
        let quote = |path: &Path| {
            let path = path
                .to_str()
                .ok_or_else(|| io::Error::other("sandbox path must be UTF-8"))?;
            serde_json::to_string(path).map_err(io::Error::other)
        };
        let executable = quote(program)?;
        let mut profile = format!(
            r#"(version 1)
            (deny default)
            (deny network*)
            (allow sysctl-read)
            (allow signal (target self))
            (allow process-exec (literal {executable}))
            (allow file-read* (literal "/") (literal {executable}) (literal "/dev/null") (literal "/dev/urandom")
                (subpath "/System/Library") (subpath "/usr/lib") (subpath "/private/var/db/dyld"))
            (allow file-write-data (literal "/dev/null"))"#
        );
        for path in &self.denied_read_paths {
            let denied = quote(&path.canonicalize()?)?;
            profile.push_str(&format!(" (deny file-read* (subpath {denied}))"));
        }
        let mut command = Command::new("/usr/bin/sandbox-exec");
        command.args(["-p", &profile]).arg(program).current_dir("/");
        Ok(command)
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn isolate(&self, _: &Path) -> io::Result<Command> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "OS sandbox unavailable",
        ))
    }
}
