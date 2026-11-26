#!/usr/bin/env python3
"""Render-only MSA deployment validation; never builds images, contacts Kubernetes, or formats storage."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
DOCKER_DIR = ROOT / "deploy" / "docker"

MSA_COMPONENTS = (
    "controller",
    "agent",
    "console",
    "gw-s3",
    "gw-nfs",
    "gw-registry",
    "gw-webdav",
    "gw-table",
    "csi",
    "cli",
)

REQUIRED_BINARIES = (
    "gamja-controller",
    "gamja-agent",
    "gamja-console",
    "gamja-gw-s3",
    "gamja-gw-nfs",
    "gamja-gw-registry",
    "gamja-gw-webdav",
    "gamja-gw-table",
    "gamja-csi",
    "gamja",
)


def run(arguments, *, cwd=ROOT, environment=None):
    result = subprocess.run(arguments, cwd=cwd, env=environment, text=True, capture_output=True)
    if result.returncode:
        detail = result.stderr.strip() or result.stdout.strip() or f"command failed: {arguments}"
        raise SystemExit(f"Deployment validation failed ({arguments[0]}): {detail}")
    return result.stdout


def compose_command():
    explicit = os.environ.get("GAMJA_COMPOSE_BIN")
    if explicit:
        return [explicit]
    standalone = shutil.which("docker-compose")
    if standalone:
        return [standalone]
    docker = shutil.which("docker")
    if docker and subprocess.run([docker, "compose", "version"], capture_output=True).returncode == 0:
        return [docker, "compose"]
    raise SystemExit("Docker Compose CLI is required (no daemon needed); or set GAMJA_COMPOSE_BIN")


def resolve_bin_dir() -> Path:
    explicit = os.environ.get("GAMJA_BIN_DIR")
    if explicit:
        bin_dir = Path(explicit).resolve()
    else:
        target = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
        bin_dir = (target / "debug").resolve()
    missing = [
        name for name in REQUIRED_BINARIES
        if not (bin_dir / name).is_file() or not os.access(bin_dir / name, os.X_OK)
    ]
    if missing:
        raise SystemExit(
            f"Build all 10 MSA binaries first (`mise run build`) or set GAMJA_BIN_DIR; "
            f"missing in {bin_dir}: {', '.join(missing)}"
        )
    return bin_dir


def clean_gamja_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GAMJA_")}


def check_dockerfiles():
    for comp in MSA_COMPONENTS:
        df = DOCKER_DIR / comp / "Dockerfile"
        if not df.is_file():
            raise SystemExit(f"Missing per-component Dockerfile: {df}")
        text = df.read_text()
        if "USER 10001:10001" not in text:
            raise SystemExit(f"{df}: must run as non-root USER 10001:10001")
        if "@sha256:" not in text:
            raise SystemExit(f"{df}: base images must use pinned @sha256 digests")
        if "strip " not in text:
            raise SystemExit(f"{df}: must strip release binary")
        if "GLIBC_TUNABLES=" not in text:
            raise SystemExit(f"{df}: must configure GLIBC_TUNABLES")
    for legacy in ("server", "control-plane", "block-csi"):
        if (DOCKER_DIR / legacy).exists():
            raise SystemExit(f"Legacy Dockerfile directory still exists: deploy/docker/{legacy}")
    print(f"Dockerfiles: all {len(MSA_COMPONENTS)} per-component minimal non-root Dockerfiles verified")


def check_controller_configs(bin_dir: Path):
    ctrl_bin = str(bin_dir / "gamja-controller")
    for name in ("controller.json", "ha-1.json", "ha-2.json", "ha-3.json", "ha-cluster.json"):
        cfg = DOCKER_DIR / "controller" / name
        run([ctrl_bin, "check-config", str(cfg)])
    print("Compose controller configs: single-node + 3-node HA JSONs accepted by real gamja-controller")


def check_service_env_config(bin_dir: Path, service_name: str, service_def: dict, label: str):
    binary_map = {
        "gamja-agent": "gamja-agent",
        "gamja-agent-1": "gamja-agent",
        "gamja-agent-2": "gamja-agent",
        "gamja-agent-3": "gamja-agent",
        "gamja-console": "gamja-console",
        "gamja-gw-s3": "gamja-gw-s3",
        "gamja-gw-nfs": "gamja-gw-nfs",
        "gamja-gw-registry": "gamja-gw-registry",
        "gamja-gw-webdav": "gamja-gw-webdav",
        "gamja-gw-table": "gamja-gw-table",
    }
    binary_name = binary_map.get(service_name)
    if not binary_name:
        return
    env = clean_gamja_env()
    for key, value in (service_def.get("environment") or {}).items():
        if value is not None:
            env[key] = str(value)
    run([str(bin_dir / binary_name), "check-config"], environment=env)


def check_docker(bin_dir: Path):
    check_dockerfiles()
    check_controller_configs(bin_dir)

    caddy = (DOCKER_DIR / "proxy" / "Caddyfile").read_text()
    for upstream in ("gamja-gw-s3:9000", "gamja-gw-registry:5000", "gamja-gw-webdav:8081", "gamja-gw-table:8000", "gamja-console:8080"):
        if upstream not in caddy:
            raise SystemExit(f"Caddyfile missing required MSA upstream: {upstream}")

    compose = compose_command()
    profiles = [
        ("default", ["-f", "compose.yaml"], set(), {"gamja-controller", "gamja-agent", "gamja-console", "gamja-gw-s3", "gamja-proxy"}),
        ("init", ["-f", "compose.yaml", "--profile", "init"], set(), {"init-storage", "init-controller"}),
        ("nfs", ["-f", "compose.yaml", "--profile", "nfs"], {"gamja-gw-nfs"}, {"gamja-gw-nfs"}),
        ("registry", ["-f", "compose.yaml", "--profile", "registry"], set(), {"gamja-gw-registry"}),
        ("webdav", ["-f", "compose.yaml", "--profile", "webdav"], set(), {"gamja-gw-webdav"}),
        ("table", ["-f", "compose.yaml", "--profile", "table"], set(), {"gamja-gw-table"}),
        ("direct", ["-f", "compose.yaml", "-f", "compose.direct.yaml", "--profile", "nfs", "--profile", "registry", "--profile", "webdav", "--profile", "table"],
         {"gamja-gw-nfs"}, {"gamja-agent", "gamja-console", "gamja-gw-s3", "gamja-gw-nfs", "gamja-gw-registry", "gamja-gw-webdav", "gamja-gw-table", "gamja-proxy"}),
        ("ha", ["-f", "compose.yaml", "-f", "compose.ha.yaml", "--profile", "init", "--profile", "nfs", "--profile", "registry", "--profile", "webdav", "--profile", "table"],
         {"gamja-gw-nfs"}, {"gamja-controller-1", "gamja-controller-2", "gamja-controller-3", "gamja-agent-1", "gamja-agent-2", "gamja-agent-3", "gamja-gw-table", "init-ha-controllers"}),
    ]

    for label, extra_args, nfs_enabled, expected_services in profiles:
        command = compose + ["--env-file", ".env.example", *extra_args, "config", "--format", "json"]
        rendered = json.loads(run(command, cwd=DOCKER_DIR))

        # 1. Verify strict 2-Zone network topology: gamja-internal MUST have internal: true.
        networks = rendered.get("networks") or {}
        if "gamja-public" not in networks or "gamja-internal" not in networks:
            raise SystemExit(f"Compose {label}: missing gamja-public or gamja-internal network")
        if networks["gamja-internal"].get("internal") is not True:
            raise SystemExit(f"Compose {label}: gamja-internal MUST have internal: true")

        services = rendered.get("services") or {}
        missing_svcs = expected_services - set(services)
        if missing_svcs:
            raise SystemExit(f"Compose {label}: missing expected services: {sorted(missing_svcs)}")
        if label == "direct" and "gamja-controller" in services:
            raise SystemExit("Compose direct: gamja-controller must NOT be active in direct bypass mode")

        # 2. Verify strict 4-Port exposure: ONLY gamja-proxy (:443 -> 8443) and optional gamja-gw-nfs (:2049 -> 2049) publish host ports.
        for svc_name, svc in services.items():
            ports = svc.get("ports") or []
            if svc_name == "gamja-proxy":
                published = [(str(p.get("published")), int(p["target"])) for p in ports]
                if published != [("443", 8443)]:
                    raise SystemExit(f"Compose {label}: gamja-proxy must publish only 443->8443, got {published}")
                svc_nets = set((svc.get("networks") or {}).keys())
                if "gamja-internal" in svc_nets:
                    raise SystemExit(f"Compose {label}: gamja-proxy must NEVER attach to gamja-internal")
            elif svc_name == "gamja-gw-nfs" and svc_name in nfs_enabled:
                published = [(str(p.get("published")), int(p["target"])) for p in ports]
                if published != [("2049", 2049)]:
                    raise SystemExit(f"Compose {label}: gamja-gw-nfs must publish only 2049->2049, got {published}")
            else:
                if ports:
                    raise SystemExit(f"Compose {label}: internal/stateless service '{svc_name}' MUST NOT publish host ports: {ports}")

            # Zone 2 isolation: controllers & agents must ONLY attach to gamja-internal (never gamja-public).
            if svc_name.startswith(("gamja-controller", "gamja-agent")):
                svc_nets = set((svc.get("networks") or {}).keys())
                if svc_nets != {"gamja-internal"}:
                    raise SystemExit(f"Compose {label}: '{svc_name}' must attach ONLY to gamja-internal, got {svc_nets}")

            # 3. Validate service config with the ACTUAL standalone MSA binary.
            check_service_env_config(bin_dir, svc_name, svc, label)

        print(f"Compose {label}: 2-Zone/4-Port topology & real MSA binary check-config verified ({len(services)} services)")


def check_helm(bin_dir: Path):
    if not shutil.which("helm") or not shutil.which("ruby"):
        raise SystemExit("Helm and Ruby's standard YAML parser are required for chart validation")
    environment = dict(os.environ, GAMJA_BIN_DIR=str(bin_dir))
    output = run([sys.executable, str(ROOT / "dev/helm/tests/check.py")], environment=environment)
    print(output.strip())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("component", nargs="?", choices=("docker", "helm"))
    component = parser.parse_args().component
    bin_dir = resolve_bin_dir()
    if component in (None, "helm"):
        check_helm(bin_dir)
    if component in (None, "docker"):
        check_docker(bin_dir)
    print("All MSA render & binary check-config validations passed; image runtime and live CSI/Ingress remain untested.")


if __name__ == "__main__":
    main()
