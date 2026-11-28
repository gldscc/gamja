use std::path::Path;
use std::process::Command;

const REQUIRED_DIST_FILES: &[&str] = &[
    "ui/dist/index.html",
    "ui/dist/assets/console.js",
    "ui/dist/assets/console.css",
];

fn main() {
    for rel in REQUIRED_DIST_FILES {
        println!("cargo:rerun-if-changed={rel}");
    }

    if REQUIRED_DIST_FILES
        .iter()
        .all(|rel| Path::new(rel).is_file())
    {
        return;
    }

    let web_dir = Path::new("web");
    if !web_dir.join("node_modules").is_dir() {
        run_npm(&[
            "--prefix",
            "web",
            "ci",
            "--prefer-offline",
            "--no-audit",
            "--no-fund",
        ]);
    }
    run_npm(&["--prefix", "web", "run", "build"]);

    for rel in REQUIRED_DIST_FILES {
        assert!(
            Path::new(rel).is_file(),
            "missing console asset after Vite build: {rel}"
        );
    }
}

fn run_npm(args: &[&str]) {
    let status = Command::new("npm").args(args).status().unwrap_or_else(|err| {
        panic!(
            "crates/dashboard/ui/dist assets are missing and failed to invoke `npm {}`: {err}. \
             Install Node.js/npm and run `npm --prefix crates/dashboard/web ci && mise run build web` first.",
            args.join(" ")
        )
    });
    assert!(
        status.success(),
        "crates/dashboard/ui/dist build command `npm {}` exited with {status}",
        args.join(" ")
    );
}
