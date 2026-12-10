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

ROOT = Path(__file__).resolve().parents[2]
# Workspace-wide inputs: a change to any of them selects every workspace crate (local loops and
# the CI lint scope alike), because each one can change how every crate compiles or lints.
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
})
# The feature-isolated console audit (#717) runs when `gamja-console` is in the affected closure
# or the audit script itself changed (#976).
CONSOLE_PACKAGE = "gamja-console"
CONSOLE_AUDIT_SCRIPT = "scripts/ci/console_binary_audit.sh"
MSA_BIN_PACKAGES = (
    "gamja-controller",
    "gamja-agent",
    "gamja-console",
    "gamja-autopilot",
    "gamja-gw-s3",
    "gamja-gw-nfs",
    "gamja-gw-registry",
    "gamja-gw-webdav",
    "gamja-gw-table",
    "gamja-gw-sqs",
    "gamja-gw-function",
    "gamja-gw-rdb",
    "gamja-id",
    "gamja-csi",
    "gamja",
)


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
        commands.insert(0, ["git", "diff", "--name-only", f"{base_ref}...HEAD"])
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
        and any(path in WORKSPACE_TRIGGER_FILES for path in changed_files)
    )

    direct: set[str] = set()
    for rel_path in changed_files:
        for rel_dir, name in dir_to_pkg:
            if rel_dir == ".":
                direct.add(name)
                break
            if rel_path == rel_dir or rel_path.startswith(f"{rel_dir}/"):
                direct.add(name)
                break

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


def ci_scope(changed_files: list[str], metadata: dict) -> dict[str, object]:
    """CI lint scope (#976): clippy over the changed crates plus their reverse-dependency closure
    (the whole workspace when a workspace-wide input changed), and whether the console audit runs."""
    workspace_fallback, _direct, affected, _all = compute_affected(changed_files, metadata, changed_only=False)
    return {
        "full": workspace_fallback,
        "clippy": None if workspace_fallback else affected,
        "console": workspace_fallback or CONSOLE_PACKAGE in affected or CONSOLE_AUDIT_SCRIPT in changed_files,
    }


def format_ci_scope(scope: dict[str, object]) -> list[str]:
    """`$GITHUB_OUTPUT` lines: `clippy_scope` is `--workspace`, `-p` flags, or empty (no clippy)."""
    crates = scope["clippy"]
    clippy = "--workspace" if crates is None else " ".join(f"-p {name}" for name in crates)  # type: ignore[union-attr]
    return [f"clippy_scope={clippy}", f"console={'true' if scope['console'] else 'false'}"]


def run_passthrough(args: list[str], *, env: dict[str, str] | None = None) -> int:
    print(f"+ {' '.join(args)}", flush=True)
    return subprocess.run(args, cwd=ROOT, env=env).returncode


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "mode",
        choices=("build", "test", "lint", "list", "ci-scope"),
        help="Action to execute on affected workspace crates (`ci-scope`: CI lint scope as $GITHUB_OUTPUT lines)",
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
        if args.full:
            scope: dict[str, object] = {"full": True, "clippy": None, "console": True}
        else:
            if not args.base:
                parser.error("ci-scope needs --base <ref> (or --full)")
            changed = collect_changed_files(detect_base_ref(args.base), committed_only=True)
            scope = ci_scope(changed, load_workspace_metadata())
            print(f"affected.py ci-scope: {len(changed)} changed files vs {args.base}", file=sys.stderr)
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
        if workspace_fallback or "gamja" in affected:
            build_flags = [flag for pkg in MSA_BIN_PACKAGES for flag in ("-p", pkg)]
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
