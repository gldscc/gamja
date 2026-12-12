#!/usr/bin/env python3
"""Component-based affected-crate runner using pure Python 3 stdlib + git + cargo metadata.

Computes directly edited Rust workspace crates and (by default) their transitive
reverse-dependents so local dev loops build, lint, and test only affected components.
"""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import sys
import tomllib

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
})
WORKSPACE_TRIGGER_PREFIXES = (
    ".cargo/config",
    "rust-toolchain",
    # Every file in the synthetic crate can affect the shared compile graph.
    "crates/workspace-hack/",
)
# The feature-isolated console audit (#717) runs when `gamja-console` is in the affected closure
# or the audit script itself changed (#976).
CONSOLE_PACKAGE = "gamja-console"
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
FIXED_CONSUMERS = frozenset({"deploy", "metrics"})


@dataclass(frozen=True)
class InputOwner:
    packages: tuple[str, ...] = ()
    units: tuple[str, ...] = ()
    # These CI tests read non-Rust or rendered artifacts, not Rust source: no clippy or reverse closure.
    runtime_tests: tuple[str, ...] = ()


# One owner table for files (exact) and directories (trailing slash). An empty
# owner is intentional; an unrecognized path still fails closed in CI.
NON_RUST_PACKAGE_INPUTS = {
    "docs/openapi/gamja-console.yaml": InputOwner(packages=(CONSOLE_PACKAGE,)),
    "crates/dashboard/web/": InputOwner(units=("web",), runtime_tests=("dashboard",)),
    # crates/contracts/tests/architecture/ssot_guards.rs::wave7f_track2_k8s_enroll_and_deploy_guards
    # crates/contracts/tests/architecture/ssot_guards.rs::edge_deployment_env_keys_are_registered_in_model
    # crates/id-vault/src/tests_verify_email.rs::emailed_confirmation_flow_passes_public_ingress_routing_boundary
    "deploy/": InputOwner(units=("deploy", "smoke"), runtime_tests=("contracts", "id-vault")),
    # Both deploy scripts feed crates/contracts/tests/architecture/ssot_guards.rs::
    # edge_deployment_env_keys_are_registered_in_model.
    # deploy.py also owns the manifest and CLI selection parser used by metrics.
    "scripts/ci/deploy.py": InputOwner(units=("deploy", "metrics", "smoke"), runtime_tests=("contracts",)),
    "scripts/ci/deploy_edge.py": InputOwner(units=("deploy",), runtime_tests=("contracts",)),
    "scripts/ci/metrics.py": InputOwner(units=("metrics",)),
    "scripts/ci/test_metrics.py": InputOwner(units=("metrics",)),
    "scripts/ci/seccomp_profile.py": InputOwner(units=("deploy", "smoke")),
    # crates/contracts/tests/architecture/ssot_guards.rs::edge_deployment_env_keys_are_registered_in_model
    "scripts/ci/smoke_edge.sh": InputOwner(units=("smoke",), runtime_tests=("contracts",)),
    CONSOLE_AUDIT_SCRIPT: InputOwner(units=("console", "web")),
    "apps/website/": InputOwner(),
    "drivers/": InputOwner(packages=("gamja-csi",)),
    "examples/": InputOwner(),
    **dict.fromkeys((
        "README.md", "AGENTS.md", "SECURITY.md", "LICENSE", "LICENSE.md", "CONTRIBUTING.md",
        "CHANGELOG.md", "scripts/ci/README.md", ".github/pull_request_template.md",
    ), InputOwner()),
}
SMOKE_PREFIXES = (
    "apps/edge/", "crates/gateway-kit/", "crates/pki/",
    "apps/gw-table/", "apps/gw-sqs/", "apps/gw-function/", "apps/gw-rdb/", "apps/gw-kvstore/",
    "apps/id-vault/", "crates/id-vault/", "apps/cli/",
)


def input_owner(path: str) -> InputOwner | None:
    if path in NON_RUST_PACKAGE_INPUTS:
        return NON_RUST_PACKAGE_INPUTS[path]
    prefix = max(
        (p for p in NON_RUST_PACKAGE_INPUTS if p.endswith("/") and path.startswith(p)),
        key=len, default=None,
    )
    if prefix is not None:
        return NON_RUST_PACKAGE_INPUTS[prefix]
    if path.startswith("docs/") and path.endswith((".md", ".mdx")):
        return InputOwner()
    return None


def is_workspace_trigger(path: str) -> bool:
    return path in WORKSPACE_TRIGGER_FILES or path.startswith(WORKSPACE_TRIGGER_PREFIXES)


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


def load_workspace_metadata(*, resolved: bool = False) -> dict:
    args = ["cargo", "metadata", "--format-version=1"]
    args += ["--all-features"] if resolved else ["--no-deps"]
    attempts = [["--locked", "--offline"], ["--locked"]]
    if not resolved:
        attempts.append([])
    for flags in attempts:
        res = run_capture([*args, *flags], check=False)
        if res.returncode == 0:
            return json.loads(res.stdout)
    raise SystemExit(f"affected.py: failed to execute `{' '.join(args)}`")


PackageIdentity = tuple[str, str, str | None]


@dataclass(frozen=True)
class LockChanges:
    entries: frozenset[PackageIdentity]
    local_names: frozenset[str]


def package_identity(package: dict) -> PackageIdentity:
    name, version, source = package["name"], package["version"], package.get("source")
    if not isinstance(name, str) or not isinstance(version, str) or (
        source is not None and not isinstance(source, str)
    ):
        raise ValueError("invalid package identity")
    return name, version, source


def parse_lockfile(content: str) -> tuple[int, dict[PackageIdentity, dict]]:
    lock = tomllib.loads(content)
    version = lock["version"]
    if type(version) is not int or not isinstance(lock["package"], list):
        raise ValueError("invalid lockfile format")
    packages = {}
    for package in lock["package"]:
        identity = package_identity(package)
        if identity in packages:
            raise ValueError("duplicate lockfile package")
        packages[identity] = package
    return version, packages


def diff_lockfiles(base: str, head: str) -> LockChanges | None:
    """Compare full records by exact identity (including checksum/dependency edits).

    The workspace has no out-of-workspace path dependencies. Equality of the
    source-less package name sets, also checked against Cargo's actual workspace
    members, proves membership stability; otherwise scope must be full.
    """
    try:
        base_version, before = parse_lockfile(base)
        head_version, after = parse_lockfile(head)
    except (KeyError, TypeError, ValueError, AttributeError):
        return None
    base_local = frozenset(name for name, _, source in before if source is None)
    head_local = frozenset(name for name, _, source in after if source is None)
    if base_version != head_version or base_local != head_local:
        return None
    changed = frozenset(key for key in before.keys() | after.keys() if before.get(key) != after.get(key))
    return LockChanges(changed, head_local)


def read_lock_changes(base_ref: str | None, *, committed_only: bool) -> LockChanges | None:
    if base_ref is None:
        return None
    try:
        # The base must be the same merge-base used by the three-dot file diff.
        merge_base = run_capture(["git", "merge-base", base_ref, "HEAD"]).stdout.strip()
        base = run_capture(["git", "show", f"{merge_base}:Cargo.lock"]).stdout
        head = (run_capture(["git", "show", "HEAD:Cargo.lock"]).stdout if committed_only
                else (ROOT / "Cargo.lock").read_text(encoding="utf-8"))
    except (SystemExit, OSError, UnicodeError):
        return None
    return diff_lockfiles(base, head)


def workspace_packages(metadata: dict) -> list[dict]:
    members = set(metadata["workspace_members"])
    return [pkg for pkg in metadata["packages"] if pkg["id"] in members]


def workspace_names(metadata: dict) -> set[str]:
    return {pkg["name"] for pkg in workspace_packages(metadata)}


def lock_affected_packages(metadata: dict, changes: LockChanges | None) -> set[str] | None:
    """Walk the resolved graph backwards from changed package identities.

    Cargo's node dependencies include normal, dev and build edges, including
    renamed dependencies. Removed identities need no head node: a surviving
    dependent's changed lock record (or replacement identity) is itself a seed.
    """
    resolve = metadata.get("resolve")
    if changes is None or resolve is None or changes.local_names != workspace_names(metadata):
        return None
    packages = {pkg["id"]: pkg for pkg in metadata["packages"]}
    parents: dict[str, set[str]] = {pkg_id: set() for pkg_id in packages}
    nodes = {node["id"]: node for node in resolve["nodes"]}
    if not set(metadata["workspace_members"]) <= nodes.keys():
        return None
    for pkg_id, node in nodes.items():
        if pkg_id not in packages:
            return None
        for dep_id in node["dependencies"]:
            if dep_id not in nodes or dep_id not in packages:
                return None
            parents[dep_id].add(pkg_id)
    reached = {pkg_id for pkg_id, pkg in packages.items() if package_identity(pkg) in changes.entries}
    queue = deque(reached)
    while queue:
        for parent in parents[queue.popleft()] - reached:
            reached.add(parent)
            queue.append(parent)
    return {packages[pkg_id]["name"] for pkg_id in reached.intersection(metadata["workspace_members"])}


def load_scope_inputs(
    changed_files: list[str], base_ref: str | None, *, committed_only: bool, changed_only: bool = False,
) -> tuple[dict, LockChanges | None]:
    metadata = load_workspace_metadata()
    if changed_only or "Cargo.lock" not in changed_files or any(map(is_workspace_trigger, changed_files)):
        return metadata, None
    changes = read_lock_changes(base_ref, committed_only=committed_only)
    if changes is not None and changes.local_names == workspace_names(metadata):
        try:
            # Never use an unlocked graph to reason about committed lock identities.
            return load_workspace_metadata(resolved=True), changes
        except SystemExit as exc:
            print(f"{exc}; selecting full scope", file=sys.stderr)
    return metadata, None


def compute_affected(
    changed_files: list[str],
    metadata: dict,
    *,
    changed_only: bool,
    ci: bool = False,
    lock_changes: LockChanges | None = None,
) -> tuple[bool, list[str], list[str], list[str]]:
    ws_root = Path(metadata["workspace_root"]).resolve()
    packages = workspace_packages(metadata)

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
    workspace_fallback = not changed_only and any(map(is_workspace_trigger, changed_files))

    direct: set[str] = set()
    runtime_direct: set[str] = set()
    for rel_path in changed_files:
        if rel_path == "Cargo.lock":
            if not changed_only and not workspace_fallback:
                lock_packages = lock_affected_packages(metadata, lock_changes)
                if lock_packages is None:
                    workspace_fallback = True
                else:
                    direct.update(lock_packages)
            continue
        owner = input_owner(rel_path)
        if owner is not None:
            mapped = set(owner.packages)
            runtime = set(owner.runtime_tests)
            if ci and not (mapped | runtime) <= pkg_by_name.keys():
                workspace_fallback = True
            direct.update(mapped.intersection(pkg_by_name))
            if not ci:
                runtime_direct.update(runtime.intersection(pkg_by_name))
                # Non-Rust directories nested inside a crate (e.g. crates/dashboard/web/)
                # keep their enclosing crate's local reverse closure.
                for rel_dir, name in dir_to_pkg:
                    if rel_dir != "." and (rel_path == rel_dir or rel_path.startswith(f"{rel_dir}/")):
                        direct.add(name)
                        break
            continue
        for rel_dir, name in dir_to_pkg:
            if rel_dir == ".":
                direct.add(name)
                break
            if rel_path == rel_dir or rel_path.startswith(f"{rel_dir}/"):
                direct.add(name)
                break
        else:
            if ci:
                workspace_fallback = True

    if workspace_fallback:
        return True, sorted(direct | runtime_direct), all_names, all_names

    if changed_only:
        ordered = sorted(direct | runtime_direct)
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

    affected.update(runtime_direct)
    return False, sorted(direct | runtime_direct), sorted(affected), all_names


def ci_scope(
    changed_files: list[str], metadata: dict, *, full: bool = False, lock_changes: LockChanges | None = None,
) -> dict[str, object]:
    """One committed-diff scope for all CI jobs, including reverse spawn consumers."""
    fallback, direct, affected, all_names = compute_affected(
        changed_files, metadata, changed_only=False, ci=True, lock_changes=lock_changes,
    )
    full = full or fallback
    all_set = set(all_names)
    testable_all = all_set - {WORKSPACE_HACK_PACKAGE}
    rust_packages = testable_all if full else set(affected) - {WORKSPACE_HACK_PACKAGE}
    owners = [owner for path in changed_files if (owner := input_owner(path)) is not None]
    units = {unit for owner in owners for unit in owner.units}
    runtime_test_packages = {pkg for owner in owners for pkg in owner.runtime_tests if pkg in testable_all}
    packages = rust_packages | runtime_test_packages
    test_packages = packages | (spawn_test_packages(rust_packages) & all_set)
    rust_binaries = [
        binary for binary in REQUIRED_BINARIES
        if full or BINARY_PACKAGES[binary] in rust_packages
    ]
    # Direct deploy inputs can change any rendered config. Keep their validation
    # binaries out of the Rust closure and the independent metrics selection.
    deploy_binaries = REQUIRED_BINARIES if "deploy" in units else rust_binaries
    hotpath = full or "bench" in rust_packages
    fixed = set(FIXED_CONSUMERS) if (full or rust_binaries) else (units & FIXED_CONSUMERS)
    if hotpath:
        fixed.add("metrics")
    build = test_packages | spawn_build_packages(test_packages) | {BINARY_PACKAGES[b] for b in deploy_binaries}
    if build and WORKSPACE_HACK_PACKAGE in all_set:
        build.add(WORKSPACE_HACK_PACKAGE)
    clippy_packages = set(rust_packages)
    if clippy_packages and not full and WORKSPACE_HACK_PACKAGE in all_set:
        clippy_packages.add(WORKSPACE_HACK_PACKAGE)
    console = full or CONSOLE_PACKAGE in rust_packages or "console" in units
    smoke = full or "smoke" in units or any(p.startswith(SMOKE_PREFIXES) for p in changed_files)
    if not smoke and "Cargo.lock" in changed_files:
        # A resolved dependency change can also affect a Compose smoke consumer,
        # despite the absence of a changed source file inside its package.
        ws_root = Path(metadata["workspace_root"]).resolve()
        smoke = any(
            pkg["name"] in direct
            and Path(pkg["manifest_path"]).resolve().relative_to(ws_root).as_posix().startswith(SMOKE_PREFIXES)
            for pkg in workspace_packages(metadata)
        )
    # The lint job runs the supply-chain checks even if no changed lock identity
    # is reachable (e.g. a lockfile comment-only edit).
    lint = full or bool(rust_packages) or console or smoke or "Cargo.lock" in changed_files
    return {
        "full": full,
        "packages": sorted(packages),
        "test_packages": sorted(test_packages),
        "clippy_packages": sorted(clippy_packages),
        "build_packages": sorted(build & all_set),
        "fixed_units": sorted(fixed),
        "deploy_binaries": sorted(deploy_binaries),
        "metrics_binaries": sorted(rust_binaries),
        "metrics_hotpath": hotpath,
        "lint": lint,
        "console": console,
        "web": full or "dashboard" in rust_packages or "web" in units,
        "smoke": smoke,
    }


def format_ci_scope(scope: dict[str, object]) -> list[str]:
    """Serialize the sole scope for GitHub job outputs, plus gates for individual steps."""
    packages = scope["packages"]
    clippy_packages = scope["clippy_packages"]
    clippy = "--workspace" if scope["full"] else " ".join(f"-p {name}" for name in clippy_packages)
    active = bool(scope["lint"] or scope["build_packages"] or scope["fixed_units"] or scope["web"])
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
        metadata, changes = load_scope_inputs(changed, args.base, committed_only=True)
        scope = ci_scope(changed, metadata, full=full, lock_changes=changes)
        for line in format_ci_scope(scope):
            print(line)
            print(f"affected.py ci-scope: {line}", file=sys.stderr)
        return 0

    base_ref = detect_base_ref(args.base)
    changed_files = collect_changed_files(base_ref)
    metadata, changes = load_scope_inputs(
        changed_files, base_ref, committed_only=False, changed_only=args.changed_only,
    )
    workspace_fallback, direct, affected, all_names = compute_affected(
        changed_files,
        metadata,
        changed_only=args.changed_only,
        lock_changes=changes,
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
