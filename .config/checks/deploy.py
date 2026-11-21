#!/usr/bin/env python3
"""Render-only deployment validation; never builds images, contacts Kubernetes or formats storage."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def run(arguments, *, cwd=ROOT, environment=None):
    result = subprocess.run(arguments, cwd=cwd, env=environment, text=True, capture_output=True)
    if result.returncode:
        raise SystemExit(result.stderr.strip() or "Deployment validation failed")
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


def check_helm(binary):
    if not shutil.which("helm") or not shutil.which("ruby"):
        raise SystemExit("Helm and Ruby's standard YAML parser are required for chart validation")
    environment = dict(os.environ, GAMJA_BIN=str(binary))
    output = run([sys.executable, str(ROOT / "dev/helm/tests/check.py")], environment=environment)
    print(output.strip())


def check_docker(binary):
    compose = compose_command()
    for label, overlay in [
        ("base", None), ("NFS", "compose.nfs.yaml"), ("Block", "compose.block.yaml"), ("Registry", "compose.registry.yaml"),
    ]:
        command = compose + ["--env-file", ".env.example"]
        command += ["-f", "compose.yaml"]
        compose_environment = None
        if overlay:
            command += ["-f", overlay]
        if label == "Block":
            command += ["--profile", "init"]
            compose_environment = dict(os.environ, GAMJA_BLOCK_WRITER="a1" * 16)
        rendered = json.loads(run(command + ["config", "--format", "json"],
                                  cwd=ROOT / "deploy/docker", environment=compose_environment))
        if [port["target"] for port in rendered["services"]["proxy"]["ports"]] != [8443]:
            raise SystemExit(f"Compose {label}: Caddy must publish only the shared HTTPS listener")
        settings = {key: value for key, value in os.environ.items() if not key.startswith("GAMJA_CONFIG__")}
        settings.update({key: str(value) for key, value in rendered["services"]["gamja"]["environment"].items() if value is not None})
        if label == "Registry":
            settings["GAMJA_CONFIG__AUTH__OIDC"] = json.dumps({
                "issuer": "https://identity.example.invalid", "client_id": "gamja-check",
            })
        run([str(binary), "native", "check-config", str(ROOT / "deploy/docker/server/native.toml")], environment=settings)
        print(f"Compose {label}: rendered settings accepted by the actual native CLI")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("component", nargs="?", choices=("all", "docker", "helm"), default="all")
    component = parser.parse_args().component
    target = ROOT / os.environ.get("CARGO_TARGET_DIR", "target")
    binary = Path(os.environ.get("GAMJA_BIN") or target / "debug/gamja").resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit("Build gamja first: mise run build server; or set GAMJA_BIN")
    if component in ("all", "helm"):
        check_helm(binary)
    if component in ("all", "docker"):
        check_docker(binary)
    print("Render checks passed; image runtime and live CSI/Ingress remain untested.")


if __name__ == "__main__":
    main()
