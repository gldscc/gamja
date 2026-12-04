use std::env;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

const REQUIRED_DIST_FILES: &[&str] = &[
    "ui/dist/index.html",
    "ui/dist/assets/console.js",
    "ui/dist/assets/console.css",
];

fn main() {
    println!("cargo:rerun-if-changed=ui/dist");
    println!("cargo:rerun-if-changed=ui/dist/assets");
    for rel in REQUIRED_DIST_FILES {
        println!("cargo:rerun-if-changed={rel}");
    }

    if !REQUIRED_DIST_FILES
        .iter()
        .all(|rel| Path::new(rel).is_file())
    {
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

    generate_dist_assets();
}

fn generate_dist_assets() {
    let assets_dir = Path::new("ui/dist/assets");
    let mut files = Vec::new();
    let entries = fs::read_dir(assets_dir)
        .unwrap_or_else(|err| panic!("failed to read {}: {err}", assets_dir.display()));

    for entry in entries {
        let entry = entry.unwrap_or_else(|err| panic!("failed to read dir entry: {err}"));
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.ends_with(".js") || name.ends_with(".css") {
            println!("cargo:rerun-if-changed=ui/dist/assets/{name}");
            files.push(name);
        }
    }

    files.sort();

    let mut code = String::from(
        "pub(crate) fn get_dist_asset(path: &str) -> Option<ConsoleAsset> {\n    match path {\n",
    );
    for name in &files {
        let content_type = if name.ends_with(".js") {
            "text/javascript; charset=utf-8"
        } else {
            "text/css; charset=utf-8"
        };
        let route = format!("/console/assets/{name}");
        let _ = writeln!(
            code,
            "        {route:?} => Some(ConsoleAsset {{\n            content_type: {content_type:?},\n            bytes: include_bytes!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/ui/dist/assets/\", {name:?})),\n        }}),"
        );
    }
    code.push_str("        _ => None,\n    }\n}\n");

    let out_dir = env::var_os("OUT_DIR").unwrap_or_else(|| panic!("OUT_DIR must be set by Cargo"));
    let out_path = Path::new(&out_dir).join("dist_assets.rs");
    #[allow(clippy::disallowed_methods)]
    // Cargo build script writing generated source into OUT_DIR without model dep.
    fs::write(&out_path, code)
        .unwrap_or_else(|err| panic!("failed to write {}: {err}", out_path.display()));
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
