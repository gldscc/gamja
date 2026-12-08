//! OS-enforced isolation for the sandbox worker and its direct integration probes.

use super::SandboxWorkerSpec;
use std::{io, path::Path, process::Command};

#[cfg(any(target_os = "linux", test))]
const LINUX_SYSTEM_MOUNTS: &[&str] = &["/usr", "/lib", "/lib64", "/bin", "/etc/ld.so.cache"];

#[cfg(any(target_os = "linux", test))]
fn linux_command(program: &Path) -> Command {
    let mut command = Command::new("/usr/bin/bwrap");
    // Keep Bubblewrap's caller UID/GID mapping so private worker binaries stay executable.
    // Bubblewrap needs namespace capabilities during setup; the worker receives none.
    // Keep its PID 1 reaper. Unlike the worker, it doesn't exec through an AppArmor
    // transition that clears the parent-death signal.
    command.args([
        "--unshare-user",
        "--disable-userns",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-pid",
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
    for &mount in LINUX_SYSTEM_MOUNTS {
        command.args(["--ro-bind-try", mount, mount]);
    }
    command
        .arg("--ro-bind")
        .arg(program)
        .args(["/sandbox-worker", "--", "/sandbox-worker"]);
    command
}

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
        for denied in &self.denied_read_paths {
            let canonical = denied.canonicalize()?;
            if LINUX_SYSTEM_MOUNTS
                .iter()
                .filter_map(|mount| Path::new(mount).canonicalize().ok())
                .any(|mount| canonical.starts_with(&mount) || mount.starts_with(&canonical))
                || program.starts_with(&canonical)
            {
                return Err(io::Error::other(
                    "sandbox system mount overlaps a gateway secret path",
                ));
            }
        }
        Ok(linux_command(program))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_command_requires_namespaces_and_only_mounts_worker_file() {
        let command = linux_command(Path::new("/private-build/worker"));
        assert_eq!(command.get_program(), "/usr/bin/bwrap");
        let args: Vec<_> = command.get_args().collect();
        for required in [
            "--unshare-user",
            "--disable-userns",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-pid",
            "--die-with-parent",
        ] {
            assert!(args.iter().any(|arg| *arg == required), "{required}");
        }
        for forbidden in [
            "--share-net",
            "--unshare-user-try",
            "--as-pid-1",
            "--uid",
            "--gid",
            "/private-build",
        ] {
            assert!(!args.iter().any(|arg| *arg == forbidden), "{forbidden}");
        }
        assert!(
            args.windows(2)
                .any(|args| args[0] == "--cap-drop" && args[1] == "ALL")
        );
        assert!(args.ends_with(&[
            "--ro-bind".as_ref(),
            "/private-build/worker".as_ref(),
            "/sandbox-worker".as_ref(),
            "--".as_ref(),
            "/sandbox-worker".as_ref(),
        ]));
    }
}
