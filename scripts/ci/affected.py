#!/usr/bin/env python3
"""Component-based affected-crate runner using pure Python 3 stdlib + git + cargo metadata.

Computes directly edited Rust workspace crates and (by default) their transitive
reverse-dependents so local dev loops build, lint, and test only affected components.
"""
from __future__ import annotations

import argparse
from collections import deque
import json
import os
from pathlib import Path
import subprocess
import sys

from deploy import MANIFEST, REQUIRED_BINARIES

ROOT = Path(__file__).resolve().parents[2]
# Feature-unification build-only crate (`scripts/ci/workspace_hack.py`): included in every
# non-empty CI compile/clippy scope so narrowed `-p` builds resolve identical third-party
# features to full `main` `--workspace` builds; never scheduled as a test package.
WORKSPACE_HACK_PACKAGE = "workspace-hack"
# Workspace-wide inputs: a change to any of them selects every workspace crate (local loops and
# the CI scope alike), because each one can change how every crate compiles or lints.
WORKSPACE_TRIGGER_FILES = frozenset({
    "Cargo.toml",
    "Cargo.lock",
    ".config/nextest.toml",
    "rust-toolchain",
    "rust-toolchain.toml",
    ".cargo/config",
    ".cargo/config.toml",
    "clippy.toml",
    ".clippy.toml",
    ".github/workflows/ci.yml",
    "scripts/ci/affected.py",
    "scripts/ci/pipeline.py",
    "scripts/ci/workspace_hack.py",
    "scripts/ci/workspace_hack_host.py",
    "scripts/ci/timings.json",
    "scripts/ci/run.sh",
    "scripts/ci/seccomp_profile.py",
    "scripts/ci/smoke_edge.sh",
})
# Every file in the synthetic crate can affect the shared compile graph, not only its
# generated manifest. Treat it as a workspace input before filtering out its test units.
WORKSPACE_TRIGGER_PREFIXES = ("crates/workspace-hack/",)
# The feature-isolated console audit (#717) runs when `gamja-console` is in the affected closure
# or the audit script itself changed (#976).
CONSOLE_PACKAGE = "gamja-console"
# Compose, Helm, and deploy unit render/check-config inputs.
CI_WORKSPACE_TRIGGER_PREFIXES = ("deploy/",)
CONSOLE_AUDIT_SCRIPT = "scripts/ci/console_binary_audit.sh"
# Test-only process edges, in the direction consumer -> executable names.
# The guard in test_affected.py proves this table against the actual test sources.
SPAWN_BINARIES = {
    "gamja": (
        "gamja", "gamja-agent", "gamja-console-admin", "gamja-console-user",
        "gamja-controller", "gamja-gw-nfs", "gamja-gw-registry", "gamja-gw-s3",
        "gamja-gw-table", "gamja-gw-webdav", "gamja-id",
    ),
}
BINARY_PACKAGES = {c["binary"]: c["package"] for c in MANIFEST["components"]}
FIXED_UNIT_INPUTS = {
    "deploy": frozenset({"scripts/ci/deploy.py", "scripts/ci/deploy_edge.py"}),
    # deploy.py also owns the manifest and CLI selection parser used by metrics.
    "metrics": frozenset({"scripts/ci/metrics.py", "scripts/ci/test_metrics.py", "scripts/ci/deploy.py"}),
}
# Non-Rust inputs with a known owner. All other unowned CI paths select full scope.
NON_RUST_PACKAGE_INPUTS = {"docs/openapi/gamja-console.yaml": CONSOLE_PACKAGE}
# Non-Rust prefix inputs owned by a non-Rust gate rather than their enclosing Cargo package.
# Each entry maps a prefix to (gate_name, runtime_test_packages) where runtime_test_packages
# run against the built artifacts without triggering Cargo reverse closure, clippy, or spawn edges.
NON_RUST_GATE_PREFIX_INPUTS = {"crates/dashboard/web/": ("web", ("dashboard",))}
DOC_FILES = frozenset({
    "README.md", "AGENTS.md", "SECURITY.md", "LICENSE", "LICENSE.md", "CONTRIBUTING.md",
    "CHANGELOG.md", "scripts/ci/README.md", ".github/pull_request_template.md",
})
SMOKE_PREFIXES = (
    "deploy/", "apps/edge/", "crates/gateway-kit/", "crates/pki/",
    "apps/gw-table/", "apps/gw-sqs/", "apps/gw-function/", "apps/gw-rdb/", "apps/gw-kvstore/",
    "apps/id-vault/", "crates/id-vault/", "apps/cli/",
)


def is_non_rust_input(path: str) -> bool:
    return (
        path in NON_RUST_PACKAGE_INPUTS
        or any(path.startswith(prefix) for prefix in NON_RUST_GATE_PREFIX_INPUTS)
        or any(path in paths for paths in FIXED_UNIT_INPUTS.values())
        or path == CONSOLE_AUDIT_SCRIPT
        or path in DOC_FILES
        or (path.startswith(("docs/", "apps/website/")) and path.endswith((".md", ".mdx")))
    )


def spawn_build_packages(consumers: set[str]) -> set[str]:
    return {
        BINARY_PACKAGES[binary]
        for consumer in consumers for binary in SPAWN_BINARIES.get(consumer, ())
    }


def spawn_test_packages(packages: set[str]) -> set[str]:
    return {
        consumer for consumer in SPAWN_BINARIES
        if spawn_build_packages({consumer}) & packages
    }


def run_capture(args: list[str], *, check: bool = True) -> subprocess.CompletedProcess[str]:
    result = subprocess.run(args, cwd=ROOT, text=True, capture_output=True)
    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"command failed: {args}"
        raise SystemExit(detail)
    return result


def git_ref_exists(ref: str) -> bool:
    return run_capture(["git", "rev-parse", "--verify", "--quiet", ref], check=False).returncode == 0


def detect_base_ref(explicit: str | None) -> str | None:
    if explicit:
        if not git_ref_exists(explicit):
            raise SystemExit(f"affected.py: base ref not found: {explicit}")
        return explicit
    for candidate in ("origin/main", "main", "HEAD~1"):
        if git_ref_exists(candidate):
            return candidate
    return None


def collect_changed_files(base_ref: str | None, *, committed_only: bool = False) -> list[str]:
    """Files changed since `base_ref`; `committed_only` ignores the working tree (CI checkouts
    carry build outputs such as the restored UI dist that are not part of the change)."""
    changed: set[str] = set()
    commands: list[list[str]] = [] if committed_only else [
        ["git", "diff", "--cached", "--name-only"],
        ["git", "diff", "--name-only"],
        ["git", "ls-files", "--others", "--exclude-standard"],
    ]
    if base_ref:
        commands.insert(0, ["git", "diff", "--name-only", "--no-renames", f"{base_ref}...HEAD"])
    for cmd in commands:
        # The CI scope fails closed: an unreadable base diff must never shrink the lint scope.
        res = run_capture(cmd, check=committed_only)
        if res.returncode == 0:
            for line in res.stdout.splitlines():
                rel = line.strip().replace("\\", "/")
                if rel:
                    changed.add(rel)
    return sorted(changed)


def load_workspace_metadata() -> dict:
    for flags in (["--locked", "--offline"], ["--locked"], []):
        res = run_capture(
            ["cargo", "metadata", "--no-deps", "--format-version=1", *flags],
            check=False,
        )
        if res.returncode == 0:
            return json.loads(res.stdout)
    raise SystemExit("affected.py: failed to execute `cargo metadata --no-deps --format-version=1`")


def compute_affected(
    changed_files: list[str],
    metadata: dict,
    *,
    changed_only: bool,
    ci: bool = False,
) -> tuple[bool, list[str], list[str], list[str]]:
    ws_root = Path(metadata["workspace_root"]).resolve()
    members = set(metadata["workspace_members"])
    packages = [pkg for pkg in metadata["packages"] if pkg["id"] in members]

    pkg_by_name: dict[str, dict] = {}
    dir_to_pkg: list[tuple[str, str]] = []
    for pkg in packages:
        name = pkg["name"]
        pkg_by_name[name] = pkg
        manifest_dir = Path(pkg["manifest_path"]).resolve().parent
        rel_dir = manifest_dir.relative_to(ws_root).as_posix()
        dir_to_pkg.append((rel_dir, name))
    # Match longest prefix first so nested crates (if any) map unambiguously.
    dir_to_pkg.sort(key=lambda item: len(item[0]), reverse=True)

    all_names = sorted(pkg_by_name)
    workspace_fallback = (
        not changed_only
        and any(path in WORKSPACE_TRIGGER_FILES
                or path.startswith(WORKSPACE_TRIGGER_PREFIXES)
                or (ci and path.startswith(CI_WORKSPACE_TRIGGER_PREFIXES))
                for path in changed_files)
    )

    direct: set[str] = set()
    for rel_path in changed_files:
        mapped = NON_RUST_PACKAGE_INPUTS.get(rel_path)
        if mapped in pkg_by_name:
            direct.add(mapped)
            continue
        if ci and any(rel_path.startswith(prefix) for prefix in NON_RUST_GATE_PREFIX_INPUTS):
            continue
        for rel_dir, name in dir_to_pkg:
            if rel_dir == ".":
                direct.add(name)
                break
            if rel_path == rel_dir or rel_path.startswith(f"{rel_dir}/"):
                direct.add(name)
                break
        else:
            if ci and not is_non_rust_input(rel_path):
                workspace_fallback = True

    if workspace_fallback:
        return True, sorted(direct), all_names, all_names

    if changed_only:
        ordered = sorted(direct)
        return False, ordered, ordered, all_names

    # Build reverse dependency graph across workspace packages (normal, dev, build deps).
    rev_deps: dict[str, set[str]] = {name: set() for name in all_names}
    for pkg in packages:
        src = pkg["name"]
        for dep in pkg.get("dependencies", []):
            dep_name = dep["name"]
            if dep_name in pkg_by_name and dep_name != src:
                rev_deps[dep_name].add(src)

    affected: set[str] = set(direct)
    queue: deque[str] = deque(sorted(direct))
    while queue:
        current = queue.popleft()
        for dependent in sorted(rev_deps.get(current, ())):
            if dependent not in affected:
                affected.add(dependent)
                queue.append(dependent)

    return False, sorted(direct), sorted(affected), all_names


def ci_scope(changed_files: list[str], metadata: dict, *, full: bool = False) -> dict[str, object]:
    """One committed-diff scope for all CI jobs, including reverse spawn consumers."""
    fallback, _direct, affected, all_names = compute_affected(
        changed_files, metadata, changed_only=False, ci=True,
    )
    full = full or fallback
    all_set = set(all_names)
    testable_all = all_set - {WORKSPACE_HACK_PACKAGE}
    rust_packages = set(testable_all if full else (set(affected) - {WORKSPACE_HACK_PACKAGE}))
    gate_hits = [
        spec for prefix, spec in NON_RUST_GATE_PREFIX_INPUTS.items()
        if any(p.startswith(prefix) for p in changed_files)
    ]
    gates = {gate for gate, _ in gate_hits}
    runtime_test_packages = {pkg for _, pkgs in gate_hits for pkg in pkgs if pkg in testable_all}
    packages = rust_packages | runtime_test_packages
    test_packages = packages | (spawn_test_packages(rust_packages) & all_set)
    binaries = [
        binary for binary in REQUIRED_BINARIES
        if full or BINARY_PACKAGES[binary] in rust_packages
    ]
    hotpath = full or "bench" in rust_packages
    fixed = {
        unit for unit, paths in FIXED_UNIT_INPUTS.items()
        if full or binaries or paths.intersection(changed_files)
    }
    if hotpath:
        fixed.add("metrics")
    build = test_packages | spawn_build_packages(test_packages) | {BINARY_PACKAGES[b] for b in binaries}
    if build and WORKSPACE_HACK_PACKAGE in all_set:
        build.add(WORKSPACE_HACK_PACKAGE)
    clippy_packages = set(rust_packages)
    if clippy_packages and not full and WORKSPACE_HACK_PACKAGE in all_set:
        clippy_packages.add(WORKSPACE_HACK_PACKAGE)
    console = full or CONSOLE_PACKAGE in rust_packages or CONSOLE_AUDIT_SCRIPT in changed_files
    smoke = full or any(p.startswith(SMOKE_PREFIXES) or p == "scripts/ci/smoke_edge.sh" for p in changed_files)
    lint = full or bool(rust_packages) or console or smoke
    return {
        "full": full,
        "packages": sorted(packages),
        "test_packages": sorted(test_packages),
        "clippy_packages": sorted(clippy_packages),
        "build_packages": sorted(build & all_set),
        "fixed_units": sorted(fixed),
        "deploy_binaries": sorted(binaries),
        "metrics_binaries": sorted(binaries),
        "metrics_hotpath": hotpath,
        "lint": lint,
        "console": console,
        "web": full or "dashboard" in rust_packages or "web" in gates,
        "smoke": smoke,
    }


def format_ci_scope(scope: dict[str, object]) -> list[str]:
    """Serialize the sole scope for GitHub job outputs, plus gates for individual steps."""
    packages = scope["packages"]
    clippy_packages = scope["clippy_packages"]
    clippy = "--workspace" if scope["full"] else " ".join(f"-p {name}" for name in clippy_packages)
    active = bool(packages or scope["fixed_units"] or scope["console"] or scope["smoke"] or scope["web"])
    return [
        f"scope={json.dumps(scope, separators=(',', ':'))}",
        f"clippy_scope={clippy}",
        f"active={str(active).lower()}",
        f"lint={str(scope['lint']).lower()}",
        f"build={str(bool(scope['build_packages'] or scope['fixed_units'])).lower()}",
        f"metrics={str('metrics' in scope['fixed_units']).lower()}",
        *(f"{key}={str(scope[key]).lower()}" for key in ("console", "web", "smoke")),
    ]


def run_passthrough(args: list[str], *, env: dict[str, str] | None = None) -> int:
    print(f"+ {' '.join(args)}", flush=True)
    return subprocess.run(args, cwd=ROOT, env=env).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode",
        choices=("build", "test", "lint", "list", "ci-scope"),
        help="Action to execute on affected workspace crates (`ci-scope`: shared CI scope as $GITHUB_OUTPUT lines)",
    )
    parser.add_argument(
        "--base",
        default=None,
        help="Git base ref for `<base>...HEAD` diff (default: origin/main, main, or HEAD~1)",
    )
    parser.add_argument(
        "--changed-only",
        action="store_true",
        help="Include strictly directly edited crate(s) without transitive reverse-dependents or workspace fallback",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Output machine-readable JSON (list mode only)",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="ci-scope only: select the whole workspace without diffing (main pushes)",
    )
    args, extra_args = parser.parse_known_args()
    if extra_args and extra_args[0] == "--":
        extra_args = extra_args[1:]
    if args.mode == "list" and extra_args:
        parser.error(f"unrecognized arguments for list mode: {' '.join(extra_args)}")

    if args.mode == "ci-scope":
        if extra_args or args.changed_only or args.json:
            parser.error("ci-scope takes only --base or --full")
        if not args.full and not args.base:
            parser.error("ci-scope needs --base <ref> (or --full)")
        full = args.full
        changed: list[str] = []
        if not full:
            try:
                changed = collect_changed_files(detect_base_ref(args.base), committed_only=True)
            except SystemExit as exc:
                print(f"affected.py ci-scope: {exc}; selecting full scope", file=sys.stderr)
                full = True
        scope = ci_scope(changed, load_workspace_metadata(), full=full)
        for line in format_ci_scope(scope):
            print(line)
            print(f"affected.py ci-scope: {line}", file=sys.stderr)
        return 0

    base_ref = detect_base_ref(args.base)
    changed_files = collect_changed_files(base_ref)
    metadata = load_workspace_metadata()
    workspace_fallback, direct, affected, all_names = compute_affected(
        changed_files,
        metadata,
        changed_only=args.changed_only,
    )

    if args.mode == "list":
        if args.json:
            print(json.dumps({
                "base_ref": base_ref,
                "changed_only": args.changed_only,
                "workspace_fallback": workspace_fallback,
                "changed_files_count": len(changed_files),
                "direct": direct,
                "affected": affected,
            }, indent=2))
        elif workspace_fallback:
            print(f"--workspace ({len(all_names)} crates; triggered by root Cargo/nextest file change)")
            for name in all_names:
                print(name)
        elif not affected:
            print("(no Rust workspace crates affected)")
        else:
            for name in affected:
                print(name)
        return 0

    if not workspace_fallback and not affected:
        print(f"affected.py: 0 Rust workspace crates affected; skipping {args.mode}.")
        return 0

    pkg_flags = ["--workspace"] if workspace_fallback else [
        flag for pkg in affected for flag in ("-p", pkg)
    ]

    if args.mode == "build":
        return run_passthrough(["cargo", "build", "--locked", *pkg_flags, *extra_args])

    if args.mode == "lint":
        if "--" in extra_args:
            return run_passthrough([
                "cargo", "clippy", "--locked", *pkg_flags, "--all-targets", *extra_args, "-D", "warnings",
            ])
        return run_passthrough([
            "cargo", "clippy", "--locked", *pkg_flags, "--all-targets", *extra_args, "--", "-D", "warnings",
        ])

    if args.mode == "test":
        test_packages = set(affected)
        if not args.changed_only:
            test_packages |= spawn_test_packages(test_packages)
        if not workspace_fallback:
            pkg_flags = [flag for pkg in sorted(test_packages) for flag in ("-p", pkg)]
        spawned = spawn_build_packages(test_packages)
        if spawned:
            build_flags = [flag for pkg in sorted(spawned) for flag in ("-p", pkg)]
            rc = run_passthrough(["cargo", "build", "--locked", *build_flags])
            if rc != 0:
                return rc
        env = dict(os.environ, GAMJA_TEST_FAST_SYNC="1")
        return run_passthrough(
            ["cargo", "nextest", "run", "--config-file", ".config/nextest.toml", "--locked", *pkg_flags, "--profile", "fast", *extra_args],
            env=env,
        )

    raise SystemExit(f"affected.py: unsupported mode: {args.mode}")


if __name__ == "__main__":
    sys.exit(main())
