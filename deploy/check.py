#!/usr/bin/env python3
"""Render-only deployment validation; never builds images, contacts Kubernetes or formats storage."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parent.parent


def run(arguments, *, cwd=ROOT, environment=None):
    result = subprocess.run(arguments, cwd=cwd, env=environment, text=True, capture_output=True)
    if result.returncode:
        raise SystemExit(result.stderr.strip() or "Deployment validation failed")
    return result.stdout


def compose_command():
    explicit = os.environ.get("GAMJA_COMPOSE_BIN")
    if explicit:
        return [explicit]
    docker = shutil.which("docker")
    if docker and subprocess.run([docker, "compose", "version"], capture_output=True).returncode == 0:
        return [docker, "compose"]
    standalone = shutil.which("docker-compose")
    if standalone:
        return [standalone]
    raise SystemExit("Docker Compose CLI is required (no daemon needed); or set GAMJA_COMPOSE_BIN")


def main():
    binary = Path(os.environ.get("GAMJA_BIN", ROOT / "target/debug/gamja")).resolve()
    if not binary.is_file() or not os.access(binary, os.X_OK):
        raise SystemExit("Build gamja first: cargo build --locked -p gamja; or set GAMJA_BIN")
    if not shutil.which("helm") or not shutil.which("ruby"):
        raise SystemExit("Helm and Ruby's standard YAML parser are required for chart validation")
    compose = compose_command()
    environment = dict(os.environ, GAMJA_BIN=str(binary))
    output = run([sys.executable, str(ROOT / "deploy/helm/tests/check.py")], environment=environment)
    print(output.strip())
    for label, files in [("base", ["compose.yaml"]), ("NFS", ["compose.yaml", "nfs.yaml"])]:
        command = compose + ["--env-file", ".env.example"]
        for file in files:
            command += ["-f", file]
        rendered = json.loads(run(command + ["config", "--format", "json"], cwd=ROOT / "deploy/compose"))
        settings = {key: value for key, value in os.environ.items() if not key.startswith("GAMJA_CONFIG__")}
        settings.update({key: str(value) for key, value in rendered["services"]["gamja"]["environment"].items() if value is not None})
        run([str(binary), "native", "check-config", str(ROOT / "deploy/container/native.toml")], environment=settings)
        print(f"Compose {label}: rendered settings accepted by the actual native CLI")
    print("Render checks passed; image runtime and live CSI/Ingress remain untested.")


if __name__ == "__main__":
    main()
