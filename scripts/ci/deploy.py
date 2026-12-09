#!/usr/bin/env python3
"""Render-only MSA deployment validation; never builds images, contacts Kubernetes, or formats storage."""
from __future__ import annotations

import argparse
import ipaddress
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
    "autopilot",
    "gw-s3",
    "gw-nfs",
    "gw-registry",
    "gw-webdav",
    "gw-table",
    "gw-sqs",
    "gw-function",
    "gw-rdb",
    "id-vault",
    "csi",
    "cli",
)

REQUIRED_BINARIES = (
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
            f"Build all {len(REQUIRED_BINARIES)} MSA binaries first (`mise run build`) or set GAMJA_BIN_DIR; "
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
        "gamja-autopilot": "gamja-autopilot",
        "gamja-gw-s3": "gamja-gw-s3",
        "gamja-gw-nfs": "gamja-gw-nfs",
        "gamja-gw-registry": "gamja-gw-registry",
        "gamja-gw-webdav": "gamja-gw-webdav",
        "gamja-gw-table": "gamja-gw-table",
        "gamja-gw-sqs": "gamja-gw-sqs",
        "gamja-gw-function": "gamja-gw-function",
        "gamja-gw-rdb": "gamja-gw-rdb",
        "gamja-id": "gamja-id",
    }
    binary_name = binary_map.get(service_name)
    if not binary_name:
        return
    env = clean_gamja_env()
    for key, value in (service_def.get("environment") or {}).items():
        if value is not None:
            env[key] = str(value)
    run([str(bin_dir / binary_name), "check-config"], environment=env)


# #646: these routes reach their cluster-mTLS-only gateways exclusively through gamja-edge-data.
EDGE_DATA_UPSTREAM = "gamja-edge-data:8443"
EDGE_DATA_ROUTES = (
    "@sqs_target", "@sqs_signed", "@lambda_signed", "@rdb_data_signed", "@rdb_data_paths",
    "@id_vault_target", "@id_vault_signed", "@id_vault_sts", "@id_vault_paths", "@table_target",
)
EDGE_DATA_GATEWAYS = {
    "gamja-gw-table": "8000", "gamja-gw-sqs": "8085", "gamja-gw-function": "8087",
    "gamja-gw-rdb": "8086", "gamja-id": "8084",
}


def caddy_handle_body(caddy: str, matcher: str) -> str:
    start = caddy.find(f"handle {matcher} {{")
    if start < 0:
        raise SystemExit(f"Caddyfile missing required route: handle {matcher}")
    end = caddy.find("}", start)
    return caddy[start:end]


def check_caddy_edge_data_routes(caddy: str):
    for upstream in ("gamja-gw-s3:9000", "gamja-gw-registry:5000", "gamja-gw-webdav:8081", "gamja-console:8080", EDGE_DATA_UPSTREAM):
        if upstream not in caddy:
            raise SystemExit(f"Caddyfile missing required MSA upstream: {upstream}")
    for name, port in EDGE_DATA_GATEWAYS.items():
        if f"{name}:{port}" in caddy:
            raise SystemExit(f"Caddyfile must NOT proxy {name}:{port} directly (route via {EDGE_DATA_UPSTREAM})")
    snippet = caddy[caddy.index("(edge_data) {"):caddy.index("(id_vault) {")]
    if EDGE_DATA_UPSTREAM not in snippet or "versions h2c" not in snippet:
        raise SystemExit(f"Caddyfile (edge_data) snippet must reverse_proxy {EDGE_DATA_UPSTREAM} over h2c")
    id_vault = caddy[caddy.index("(id_vault) {"):]
    if "import edge_data" not in id_vault[:id_vault.index("}")]:
        raise SystemExit("Caddyfile (id_vault) snippet must import edge_data")
    for matcher in EDGE_DATA_ROUTES:
        body = caddy_handle_body(caddy, matcher)
        if "import edge_data" not in body and "import id_vault" not in body:
            raise SystemExit(f"Caddyfile handle {matcher} must route through gamja-edge-data")


def check_edge_data_service(label: str, services: dict):
    edge = services.get("gamja-edge-data")
    if edge is None:
        raise SystemExit(f"Compose {label}: missing gamja-edge-data (sole entry for the cluster-mTLS gateways)")
    env = edge.get("environment") or {}
    if str(env.get("GAMJA_EDGE_UPSTREAM_TLS")).lower() != "true":
        raise SystemExit(f"Compose {label}: gamja-edge-data must dial gateways over mTLS (GAMJA_EDGE_UPSTREAM_TLS=true)")
    if "gamja-internal" not in (edge.get("networks") or {}):
        raise SystemExit(f"Compose {label}: gamja-edge-data must attach to gamja-internal to reach the gateways")
    published = [(str(p.get("published")), int(p["target"])) for p in edge.get("ports") or []]
    if label == "direct":
        if env.get("GAMJA_EDGE_TLS_MODE") != "tls" or published != [("8444", 8443)]:
            raise SystemExit(f"Compose direct: gamja-edge-data must publish only 8444->8443 over rustls TLS, got {published} mode={env.get('GAMJA_EDGE_TLS_MODE')}")
    elif published:
        raise SystemExit(f"Compose {label}: gamja-edge-data must stay behind gamja-proxy, got {published}")
    for name in EDGE_DATA_GATEWAYS:
        gw_env = (services.get(name) or {}).get("environment") or {}
        trusted = sorted(k for k in gw_env if k.startswith("GAMJA_TRUSTED_PROXY_"))
        if trusted:
            raise SystemExit(f"Compose {label}: {name} trusts only verified PeerRole::Edge peers; drop {trusted}")


def check_docker(bin_dir: Path):
    check_dockerfiles()
    check_controller_configs(bin_dir)

    caddy = (DOCKER_DIR / "proxy" / "Caddyfile").read_text()
    check_caddy_edge_data_routes(caddy)
    for forbidden in ("@table_vec", "/v1/tables/*", "header X-Amz-Target *"):
        if forbidden in caddy:
            raise SystemExit(f"Caddyfile must NOT contain purged legacy route rule: {forbidden}")
    if caddy.index("@id_vault_target") >= caddy.index("@table_target"):
        raise SystemExit("Caddyfile must route @id_vault_target (KMS/SecretsManager) BEFORE @table_target")
    for line in caddy.splitlines():
        if line.strip().startswith("@console ") and "/sts" in line:
            raise SystemExit(f"Caddyfile @console must NOT route /sts (gamja-id owns POST /sts): {line}")

    compose = compose_command()
    profiles = [
        ("default", ["-f", "compose.yaml"], set(), {"gamja-controller", "gamja-agent", "gamja-console", "gamja-gw-s3", "gamja-proxy"}),
        ("autopilot", ["-f", "compose.yaml", "-f", "compose.autopilot.yaml"], set(), {"gamja-controller", "gamja-agent", "gamja-console", "gamja-autopilot", "gamja-gw-s3", "gamja-proxy"}),
        ("init", ["-f", "compose.yaml", "--profile", "init"], set(), {"init-storage", "init-controller"}),
        ("nfs", ["-f", "compose.yaml", "--profile", "nfs"], {"gamja-gw-nfs"}, {"gamja-gw-nfs"}),
        ("registry", ["-f", "compose.yaml", "--profile", "registry"], set(), {"gamja-gw-registry"}),
        ("webdav", ["-f", "compose.yaml", "--profile", "webdav"], set(), {"gamja-gw-webdav"}),
        ("table", ["-f", "compose.yaml", "--profile", "table"], set(), {"gamja-gw-table"}),
        ("sqs", ["-f", "compose.yaml", "--profile", "sqs"], set(), {"gamja-gw-sqs"}),
        ("function", ["-f", "compose.yaml", "--profile", "function"], set(), {"gamja-gw-function"}),
        ("rdb", ["-f", "compose.yaml", "--profile", "rdb"], set(), {"gamja-gw-rdb"}),
        ("id-vault", ["-f", "compose.yaml", "--profile", "id-vault"], set(), {"gamja-id"}),
        ("direct", ["-f", "compose.yaml", "-f", "compose.direct.yaml", "--profile", "nfs", "--profile", "registry", "--profile", "webdav", "--profile", "table", "--profile", "sqs", "--profile", "function", "--profile", "rdb", "--profile", "id-vault"],
         {"gamja-gw-nfs"}, {"gamja-agent", "gamja-console", "gamja-gw-s3", "gamja-gw-nfs", "gamja-gw-registry", "gamja-gw-webdav", "gamja-gw-table", "gamja-gw-sqs", "gamja-gw-function", "gamja-gw-rdb", "gamja-id", "gamja-proxy"}),
        ("ha", ["-f", "compose.yaml", "-f", "compose.ha.yaml", "--profile", "init", "--profile", "nfs", "--profile", "registry", "--profile", "webdav", "--profile", "table", "--profile", "sqs", "--profile", "function", "--profile", "rdb", "--profile", "id-vault"],
         {"gamja-gw-nfs"}, {"gamja-controller-1", "gamja-controller-2", "gamja-controller-3", "gamja-agent-1", "gamja-agent-2", "gamja-agent-3", "gamja-gw-table", "gamja-gw-sqs", "gamja-gw-function", "gamja-gw-rdb", "gamja-id", "init-ha-controllers"}),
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
            elif svc_name == "gamja-edge-data":
                pass  # checked by check_edge_data_service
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

        check_edge_data_service(label, services)

        if label == "autopilot":
            console_env = (services["gamja-console"].get("environment") or {})
            if console_env.get("GAMJA_AUTOPILOT_URL") != "https://gamja-autopilot:8082":
                raise SystemExit(f"Compose autopilot: gamja-console must proxy to https://gamja-autopilot:8082, got {console_env.get('GAMJA_AUTOPILOT_URL')}")

        print(f"Compose {label}: 2-Zone/4-Port topology & real MSA binary check-config verified ({len(services)} services)")


def render_helm_docs(*extra_args: str) -> list[dict]:
    import tempfile
    ruby_yaml = 'require "yaml"; require "json"; puts JSON.generate(YAML.load_stream(STDIN.read).compact)'
    rendered = run([
        "helm", "template", "test", str(ROOT / "deploy" / "helm"),
        "--namespace", "storage", "--kube-version", "1.29.0", *extra_args,
    ])
    return json.loads(subprocess.run(["ruby", "-e", ruby_yaml], input=rendered, text=True, capture_output=True, check=True).stdout)


def check_helm_autopilot(bin_dir: Path):
    import tempfile
    # 1. Default opt-in check: autopilot.enabled=false (default) must NOT render autopilot resources.
    default_docs = render_helm_docs("--set", "networkPolicy.enabled=true")
    default_names = {(d["kind"], d["metadata"]["name"]) for d in default_docs}
    if ("Deployment", "test-gamja-autopilot") in default_names or ("Service", "test-gamja-autopilot") in default_names:
        raise SystemExit("Helm default render must keep autopilot.enabled=false")
    default_cm = next(d["data"] for d in default_docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("-config"))
    if "autopilot.toml" in default_cm:
        raise SystemExit("Helm default render must omit autopilot.toml when autopilot.enabled=false")

    # 2. Enabled check: autopilot.enabled=true + cluster mTLS + NetworkPolicy LLM egress isolation.
    enabled_docs = render_helm_docs(
        "--set", "autopilot.enabled=true",
        "--set", "networkPolicy.enabled=true",
        "--set", "ingress.enabled=true",
        "--set", "ingress.className=nginx",
        "--set", "ingress.tlsSecretName=gamja-tls",
        "--set", "auth.publicOrigin=https://gamja.example.invalid",
        "--set", "auth.trustedProxyCIDRs[0]=10.240.10.0/24",
    )
    enabled_by_id = {(d["kind"], d["metadata"]["name"]): d for d in enabled_docs}
    ap_dep = enabled_by_id.get(("Deployment", "test-gamja-autopilot"))
    ap_svc = enabled_by_id.get(("Service", "test-gamja-autopilot"))
    if not ap_dep or not ap_svc:
        raise SystemExit("Helm --set autopilot.enabled=true must render Deployment & Service for gamja-autopilot")
    ap_spec = ap_dep["spec"]["template"]["spec"]
    if ap_spec["securityContext"]["runAsUser"] != 10001 or ap_spec["containers"][0]["command"] != ["/usr/local/bin/gamja-autopilot"]:
        raise SystemExit("Helm autopilot Deployment must run non-root 10001 /usr/local/bin/gamja-autopilot")
    console_env = {
        e["name"]: e.get("value")
        for e in enabled_by_id[("Deployment", "test-gamja-console")]["spec"]["template"]["spec"]["containers"][0]["env"]
    }
    if console_env.get("GAMJA_AUTOPILOT_URL") != "https://test-gamja-autopilot:8082":
        raise SystemExit(f"Helm console Deployment missing HTTPS GAMJA_AUTOPILOT_URL proxy target: {console_env}")
    if "GAMJA_AI_API_KEY" in console_env:
        raise SystemExit("Helm console Deployment must NEVER hold GAMJA_AI_API_KEY")

    # Validate autopilot.toml with real `gamja-autopilot check-config` (must pass in cluster mode and fail closed without [bootstrap]).
    enabled_cm = next(d["data"] for d in enabled_docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("-config"))
    with tempfile.TemporaryDirectory(prefix="gamja-helm-ap-") as d:
        cfg_path = Path(d) / "autopilot.toml"
        cfg_path.write_text(enabled_cm["autopilot.toml"])
        run([str(bin_dir / "gamja-autopilot"), "check-config", str(cfg_path)], environment=clean_gamja_env())
        no_boot_path = Path(d) / "autopilot-no-boot.toml"
        no_boot_path.write_text(enabled_cm["autopilot.toml"].split("[bootstrap]")[0])
        no_boot = subprocess.run(
            [str(bin_dir / "gamja-autopilot"), "check-config", str(no_boot_path)],
            cwd=ROOT, env=clean_gamja_env(), text=True, capture_output=True,
        )
        if no_boot.returncode == 0:
            raise SystemExit("gamja-autopilot check-config must fail closed without [bootstrap] cluster config")

    # Verify NetworkPolicy: ONLY gamja-autopilot gets 443/11434 LLM egress; gamja-console has 0 external egress.
    console_np = enabled_by_id[("NetworkPolicy", "test-gamja-console-egress")]["spec"]
    console_egress_json = json.dumps(console_np["egress"])
    if "443" in console_egress_json or "11434" in console_egress_json or "ipBlock" in console_egress_json:
        raise SystemExit(f"Helm console NetworkPolicy must stay strictly internal with 0 external egress: {console_egress_json}")
    ap_np = enabled_by_id[("NetworkPolicy", "test-gamja-autopilot")]["spec"]
    egress_ports = {p["port"] for rule in ap_np["egress"] for p in rule.get("ports", [])}
    if not {443, 11434}.issubset(egress_ports):
        raise SystemExit(f"Helm autopilot NetworkPolicy must allow 443/11434 LLM egress, got ports {egress_ports}")

    # Verify Ingress never exposes autopilot.
    ing = enabled_by_id[("Ingress", "test-gamja")]["spec"]
    if "test-gamja-autopilot" in json.dumps(ing):
        raise SystemExit("Helm Ingress must NEVER expose gamja-autopilot")

    # Verify autopilot validation rejection cases.
    for bad_args, reason in [
        (["--set", "autopilot.port=9090", "--set", "autopilot.metricsPort=9090"], "autopilot.port == autopilot.metricsPort"),
        (["--set", "autopilot.enabled=true", "--set", "connection.mode=direct", "--set", "connection.directTlsSecret=gamja-tls"], "autopilot.enabled=true with connection.mode=direct"),
    ]:
        bad = subprocess.run(
            ["helm", "template", "test", str(ROOT / "deploy" / "helm"), *bad_args],
            cwd=ROOT, text=True, capture_output=True,
        )
        if bad.returncode == 0:
            raise SystemExit(f"Helm must reject {reason}")
    print("Helm autopilot opt-in (default=false, enabled=true, check-config, 443/11434 egress isolation) verified.")


def check_edge_data_only_ingress(by_id: dict, component: str, port: int):
    """#646: a cluster-mTLS gateway is never selected by public-http; only edge-data reaches it."""
    public_np = by_id[("NetworkPolicy", "test-gamja-public-http")]["spec"]
    public_pods = public_np["podSelector"]["matchExpressions"][0]["values"]
    if component in public_pods or "edge-data" not in public_pods:
        raise SystemExit(f"Helm public-http NetworkPolicy must select edge-data and never {component}, got {public_pods}")
    np = by_id.get(("NetworkPolicy", f"test-gamja-{component}-from-edge-data"))
    if np is None:
        raise SystemExit(f"Helm must render NetworkPolicy test-gamja-{component}-from-edge-data")
    ports = {p["port"] for rule in np["spec"]["ingress"] for p in rule.get("ports", [])}
    if ports != {port}:
        raise SystemExit(f"Helm {component}-from-edge-data must admit only TCP {port}, got {ports}")


def check_helm_id_vault(bin_dir: Path):
    import tempfile
    default_docs = render_helm_docs("--set", "networkPolicy.enabled=true")
    default_names = {(d["kind"], d["metadata"]["name"]) for d in default_docs}
    if ("Deployment", "test-gamja-id-vault") in default_names or ("Service", "test-gamja-id-vault") in default_names:
        raise SystemExit("Helm default render must keep idVault.enabled=false")
    default_cm = next(d["data"] for d in default_docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("-config"))
    if "id-vault.toml" in default_cm:
        raise SystemExit("Helm default render must omit id-vault.toml when idVault.enabled=false")

    enabled_docs = render_helm_docs(
        "--set", "idVault.enabled=true",
        "--set", "idVault.externalEgressCIDRs[0]=198.51.100.0/24",
        "--set", "networkPolicy.enabled=true",
        "--set", "networkPolicy.httpCIDRs[0]=10.240.10.0/24",
        "--set", "ingress.enabled=true",
        "--set", "ingress.className=nginx",
        "--set", "ingress.tlsSecretName=gamja-tls",
        "--set", "ingress.idVaultHost=id.gamja.example.invalid",
        "--set", "auth.publicOrigin=https://gamja.example.invalid",
        "--set", "auth.trustedProxyCIDRs[0]=10.240.10.0/24",
    )
    enabled_by_id = {(d["kind"], d["metadata"]["name"]): d for d in enabled_docs}
    if ("Deployment", "test-gamja-id-vault") not in enabled_by_id or ("Service", "test-gamja-id-vault") not in enabled_by_id:
        raise SystemExit("Helm --set idVault.enabled=true must render Deployment & Service for gamja-id")
    check_edge_data_only_ingress(enabled_by_id, "id-vault", 8084)
    id_np = enabled_by_id[("NetworkPolicy", "test-gamja-id-vault")]["spec"]
    id_egress_ports = {p["port"] for rule in id_np["egress"] for p in rule.get("ports", [])}
    if not {443, 587, 465}.issubset(id_egress_ports):
        raise SystemExit(f"Helm id-vault NetworkPolicy must allow 443/587/465 when externalEgressCIDRs set, got {id_egress_ports}")
    ing = enabled_by_id[("Ingress", "test-gamja")]["spec"]
    id_rule = next((r for r in ing["rules"] if r.get("host") == "id.gamja.example.invalid"), None)
    if id_rule is None:
        raise SystemExit("Helm Ingress missing rule for ingress.idVaultHost")
    id_backends = {p["backend"]["service"]["name"] for p in id_rule["http"]["paths"]}
    if id_backends != {"test-gamja-edge-data"}:
        raise SystemExit(f"Helm Ingress idVaultHost must route only to test-gamja-edge-data, got {id_backends}")
    id_paths = {(p["path"], p["pathType"]) for p in id_rule["http"]["paths"]}
    if ("/verify-email", "Exact") not in id_paths or ("/v1/idp/email/", "Prefix") not in id_paths:
        raise SystemExit(f"Helm Ingress idVaultHost must expose /verify-email (Exact) and /v1/idp/email/ (Prefix), got {id_paths}")
    enabled_cm = next(d["data"] for d in enabled_docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("-config"))
    if "data_dir" in enabled_cm["id-vault.toml"]:
        raise SystemExit("Helm id-vault.toml must use cluster BootstrapConfig, never standalone data_dir")
    with tempfile.TemporaryDirectory(prefix="gamja-helm-id-") as d:
        cfg_path = Path(d) / "id-vault.toml"
        cfg_path.write_text(enabled_cm["id-vault.toml"])
        run([str(bin_dir / "gamja-id"), "check-config", str(cfg_path)], environment=clean_gamja_env())
    print("Helm idVault opt-in (default=false, enabled=true, check-config, Ingress, NetworkPolicy 443/587/465) verified.")


FUNCTION_BLOCKED_IPV4 = {
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.0.0.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4",
}
FUNCTION_BLOCKED_IPV6 = {
    "::/64", "::1/128", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:2::/48",
    "2001:db8::/32", "2002::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
}


def function_egress_rules(docs: list[dict]) -> list[dict]:
    """Return gw-function egress rules after asserting every rule names its peers AND its ports."""
    spec = next(
        d["spec"] for d in docs
        if d["kind"] == "NetworkPolicy" and d["metadata"]["name"] == "test-gamja-gw-function-egress"
    )
    if spec["policyTypes"] != ["Egress"] or spec["podSelector"]["matchLabels"].get("app.kubernetes.io/component") != "gw-function":
        raise SystemExit(f"Helm gw-function-egress must be an Egress policy selecting gw-function: {spec}")
    for rule in spec["egress"]:
        if not rule.get("to") or not rule.get("ports") or not all(rule["to"]):
            raise SystemExit(f"Helm gw-function-egress rules must never omit `to` or `ports`: {rule}")
        ports = {(p["port"], p["protocol"]) for p in rule["ports"]}
        if any("ipBlock" in peer for peer in rule["to"]) and ports != {(443, "TCP")}:
            raise SystemExit(f"Helm gw-function-egress ipBlock peers must be limited to 443/TCP: {rule}")
    return spec["egress"]


def function_pod_targets(rules: list[dict]) -> set[tuple[str, int]]:
    """Return every (component, port) reachable through a podSelector peer."""
    return {
        (peer["podSelector"]["matchLabels"].get("app.kubernetes.io/component"), port["port"])
        for rule in rules for peer in rule["to"] if "podSelector" in peer for port in rule["ports"]
    }


def check_function_public_blocks(rules: list[dict], expected: dict[str, set[str]]):
    """Assert :443 ipBlocks match `expected` (cidr -> ranges that must be excluded) and are API-valid."""
    blocks = {peer["ipBlock"]["cidr"]: peer["ipBlock"].get("except", []) for rule in rules for peer in rule["to"] if "ipBlock" in peer}
    if set(blocks) != set(expected):
        raise SystemExit(f"Helm gw-function-egress ipBlocks must be {sorted(expected)}, got {sorted(blocks)}")
    for cidr, required in expected.items():
        parent = ipaddress.ip_network(cidr)
        excluded = [ipaddress.ip_network(item) for item in blocks[cidr]]
        for net in excluded:
            # The Kubernetes API requires strict subsets and rejects IPv4-mapped excepts under ::/0.
            mapped = net.version == 6 and net.network_address.ipv4_mapped is not None
            if net.version != parent.version or net == parent or not net.subnet_of(parent) or mapped:
                raise SystemExit(f"Helm gw-function-egress except {net} is not a valid strict subset of {cidr}")
        for item in required:
            if not any(ipaddress.ip_network(item).subnet_of(net) for net in excluded):
                raise SystemExit(f"Helm gw-function-egress {cidr} must exclude {item}")


def check_helm_function(bin_dir: Path):
    import tempfile
    # 1. Default opt-in check: function.enabled=false must not render or mention gw-function anywhere.
    default_docs = render_helm_docs("--set", "networkPolicy.enabled=true", "--set", "observability.serviceMonitor.enabled=true")
    if "gw-function" in json.dumps(default_docs):
        raise SystemExit("Helm default render must keep function.enabled=false and omit every gw-function resource")

    # 2. Enabled check: workload, config, public ingress, and strict egress.
    base = (
        "--set", "function.enabled=true",
        "--set", "networkPolicy.enabled=true",
        "--set", "networkPolicy.httpCIDRs[0]=10.240.10.0/24",
        "--set", r"networkPolicy.internalPeers[0].namespaceSelector.matchLabels.kubernetes\.io/metadata\.name=gamja-control",
    )
    docs = render_helm_docs(
        *base,
        "--set", "function.podDisruptionBudget.enabled=true",
        "--set", "function.autoscaling.enabled=true",
        "--set", "ingress.enabled=true",
        "--set", "ingress.className=nginx",
        "--set", "ingress.tlsSecretName=gamja-tls",
        "--set", "ingress.functionHost=function.gamja.example.invalid",
        "--set", "auth.trustedProxyCIDRs[0]=10.240.10.0/24",
    )
    by_id = {(d["kind"], d["metadata"]["name"]): d for d in docs}
    for kind in ("Deployment", "Service", "ServiceAccount", "PodDisruptionBudget", "HorizontalPodAutoscaler"):
        if (kind, "test-gamja-gw-function") not in by_id:
            raise SystemExit(f"Helm --set function.enabled=true must render {kind} test-gamja-gw-function")
    pod = by_id[("Deployment", "test-gamja-gw-function")]["spec"]["template"]["spec"]
    container = pod["containers"][0]
    if (
        pod["serviceAccountName"] != "test-gamja-gw-function"
        or pod["automountServiceAccountToken"] is not False
        or pod["securityContext"]["runAsUser"] != 10001
        or pod["securityContext"]["runAsNonRoot"] is not True
        or container["command"] != ["/usr/local/bin/gamja-gw-function"]
        or container["securityContext"] != {
            "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True, "capabilities": {"drop": ["ALL"]},
        }
    ):
        raise SystemExit("Helm gw-function Deployment must run non-root 10001 with read-only rootfs, no capabilities, and no automounted token")
    ingress_json = json.dumps(by_id[("Ingress", "test-gamja")]["spec"])
    if "test-gamja-gw-function" in ingress_json or "test-gamja-edge-data" not in ingress_json:
        raise SystemExit("Helm Ingress must route ingress.functionHost to test-gamja-edge-data, never test-gamja-gw-function")
    check_edge_data_only_ingress(by_id, "gw-function", 8087)

    rules = function_egress_rules(docs)
    if function_pod_targets(rules) != {("agent", 7000), ("controller", 7443)}:
        raise SystemExit(f"Helm gw-function-egress must reach only agent/controller pods by default, got {function_pod_targets(rules)}")
    namespaces = {
        (peer["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"], port["port"], port["protocol"])
        for rule in rules for peer in rule["to"] if "namespaceSelector" in peer for port in rule["ports"]
    }
    if namespaces != {("gamja-control", 7443, "TCP"), ("kube-system", 53, "UDP"), ("kube-system", 53, "TCP")}:
        raise SystemExit(f"Helm gw-function-egress must limit namespaces to controller :7443 and DNS :53, got {namespaces}")
    check_function_public_blocks(rules, {"0.0.0.0/0": FUNCTION_BLOCKED_IPV4})

    config = next(d["data"] for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"].endswith("-config"))
    with tempfile.TemporaryDirectory(prefix="gamja-helm-function-") as d:
        cfg_path = Path(d) / "gw-function.toml"
        cfg_path.write_text(config["gw-function.toml"])
        run([str(bin_dir / "gamja-gw-function"), "check-config", str(cfg_path)], environment=clean_gamja_env())

    # 3. Egress variants: operator exclusions per IP family, allowlist replacement, no public egress.
    dual_stack = render_helm_docs(
        *base, "--set", "function.enableIpv6Egress=true",
        "--set", "function.egressBlockedCIDRs={203.0.113.0/24,2600:1f00::/24}",
    )
    check_function_public_blocks(function_egress_rules(dual_stack), {
        "0.0.0.0/0": FUNCTION_BLOCKED_IPV4 | {"203.0.113.0/24"},
        "::/0": FUNCTION_BLOCKED_IPV6 | {"2600:1f00::/24"},
    })
    allowlist = render_helm_docs(*base, "--set", "function.externalEgressCIDRs={104.16.0.0/13,2606:4700::/32}")
    check_function_public_blocks(function_egress_rules(allowlist), {"104.16.0.0/13": set(), "2606:4700::/32": set()})
    closed = render_helm_docs(*base, "--set", "function.allowPublicHttpsEgress=false")
    check_function_public_blocks(function_egress_rules(closed), {})

    # 4. Internal gateway access opens only enabled data gateways, on both the egress and ingress side.
    internal = render_helm_docs(*base, "--set", "function.internalGatewayAccess.enabled=true", "--set", "sqs.enabled=true", "--set", "rdb.enabled=true")
    targets = function_pod_targets(function_egress_rules(internal))
    if targets != {("agent", 7000), ("controller", 7443), ("gw-s3", 9000), ("gw-sqs", 8085)}:
        raise SystemExit(f"Helm internalGatewayAccess must open only enabled gw-s3/gw-sqs/gw-table, got {targets}")
    admitted = {
        (d["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/component"], d["spec"]["ingress"][0]["ports"][0]["port"])
        for d in internal if d["kind"] == "NetworkPolicy" and d["metadata"]["name"].endswith("-from-function")
    }
    if admitted != {("gw-s3", 9000), ("gw-sqs", 8085)}:
        raise SystemExit(f"Helm internalGatewayAccess must admit gw-function ingress on the same gateways, got {admitted}")

    # 5. Rejection matrix.
    rejections = [
        ("function.metricsPort=8087", "must differ"),
        ("function.requestTimeoutSeconds=59", "maxTimeoutSeconds"),
        ("function.drainTimeoutSeconds=66", "drainTimeoutSeconds"),
        ("function.maxBodyBytes=4096", "maxPayloadBytes"),
        ("function.maxBlockingWorkers=4", "function.runtime.maxIsolates must be less than function.maxBlockingWorkers"),
        ("function.resources.limits.memory=1024Mi", "function.resources.limits.memory must be at least 2248 MiB"),
        ("networkPolicy.enabled=false", "function.enabled requires networkPolicy.enabled=true"),
        ("function.externalEgressCIDRs={104.16.0.0/13},function.egressBlockedCIDRs={104.16.1.0/24}", "mutually exclusive"),
        ("function.egressBlockedCIDRs={0.0.0.0/0}", "egressBlockedCIDRs"),
        ("function.egressBlockedCIDRs={::ffff:0:0/96}", "egressBlockedCIDRs"),
        ("function.autoscaling.enabled=true,function.autoscaling.maxReplicas=1", "maxReplicas"),
        ("function.podDisruptionBudget.minAvailable=1,function.podDisruptionBudget.maxUnavailable=1", "podDisruptionBudget"),
    ] + [
        (f"function.externalEgressCIDRs={{{cidr}}}", "externalEgressCIDRs")
        for cidr in (
            "0.0.0.0/0", "0.0.0.0/1", "10.1.2.3/32", "100.0.0.0/8", "169.254.169.254/32", "172.0.0.0/8", "192.0.0.0/16",
            "::/0", "fd00::/8", "2000::/3", "2001::/32", "2001:db8::/32", "2002:a00::/24",
        )
    ]
    for values, reason in rejections:
        bad = subprocess.run(
            ["helm", "template", "test", str(ROOT / "deploy" / "helm"), *base, "--set", values],
            cwd=ROOT, text=True, capture_output=True,
        )
        if bad.returncode == 0 or reason not in bad.stderr:
            raise SystemExit(f"Helm must reject {values} ({reason}): {bad.stderr}")
    print(f"Helm function opt-in (default=false, check-config, strict gw-function-egress, {len(rejections)} rejections) verified.")


def check_helm_edge_data():
    """#646: API ingress hosts reach the cluster-mTLS gateways only through gamja-edge-data."""
    hosts = {
        "tableHost": ("table", "table.gamja.example.invalid", "gw-table"),
        "sqsHost": ("sqs", "sqs.gamja.example.invalid", "gw-sqs"),
        "functionHost": ("function", "lambda.gamja.example.invalid", "gw-function"),
        "rdbDataHost": ("rdb", "rds-data.gamja.example.invalid", "gw-rdb"),
        "idVaultHost": ("idVault", "id.gamja.example.invalid", "id-vault"),
    }
    args = [
        "--set", "ingress.enabled=true",
        "--set", "ingress.className=nginx",
        "--set", "ingress.tlsSecretName=gamja-tls",
        "--set", "auth.publicOrigin=https://gamja.example.invalid",
        "--set", "auth.trustedProxyCIDRs[0]=10.240.10.0/24",
        "--set", "idVault.externalEgressCIDRs[0]=198.51.100.0/24",
        "--set", "networkPolicy.enabled=true",
        "--set", "networkPolicy.httpCIDRs[0]=10.240.10.0/24",
    ]
    for key, (component, host, _) in hosts.items():
        args += ["--set", f"{component}.enabled=true", "--set", f"ingress.{key}={host}"]
    docs = render_helm_docs(*args)
    by_id = {(d["kind"], d["metadata"]["name"]): d for d in docs}
    rules = {r["host"]: r for r in by_id[("Ingress", "test-gamja")]["spec"]["rules"]}
    for _, host, _ in hosts.values():
        backends = {p["backend"]["service"]["name"] for p in rules[host]["http"]["paths"]}
        if backends != {"test-gamja-edge-data"}:
            raise SystemExit(f"Helm Ingress host {host} must route only to test-gamja-edge-data, got {backends}")
    ingress_json = json.dumps(by_id[("Ingress", "test-gamja")])
    for _, _, svc in hosts.values():
        if f'"test-gamja-{svc}"' in ingress_json:
            raise SystemExit(f"Helm Ingress must NOT reference test-gamja-{svc} directly (cluster mTLS only)")
    edge_toml = by_id[("ConfigMap", "test-gamja-edge-data")]["data"]["edge-data.toml"]
    for needle in ("upstream_tls = true", 'trusted_outer_cidrs = ["10.240.10.0/24"]'):
        if needle not in edge_toml:
            raise SystemExit(f"Helm edge-data.toml missing `{needle}`")
    for _, _, svc in hosts.values():
        if f'addr = "test-gamja-{svc}:' not in edge_toml:
            raise SystemExit(f"Helm edge-data.toml missing mTLS upstream for test-gamja-{svc}")
    gateway_cm = next(d["data"] for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "test-gamja-config")
    for name in ("gw-table.toml", "gw-sqs.toml", "gw-function.toml", "gw-rdb.toml"):
        if "trusted_proxy" in gateway_cm.get(name, ""):
            raise SystemExit(f"Helm {name} must not trust proxy CIDRs (forwarded headers come only from PeerRole::Edge)")
    print("Helm edge-data ingress routing (5 hosts -> edge-data, mTLS upstreams, no gateway CIDR trust) verified.")


def check_helm(bin_dir: Path):
    if not shutil.which("helm") or not shutil.which("ruby"):
        raise SystemExit("Helm and Ruby's standard YAML parser are required for chart validation")
    environment = dict(os.environ, GAMJA_BIN_DIR=str(bin_dir))
    output = run([sys.executable, str(ROOT / "deploy/helm/tests/check.py")], environment=environment)
    print(output.strip())
    check_helm_autopilot(bin_dir)
    check_helm_id_vault(bin_dir)
    check_helm_function(bin_dir)
    check_helm_edge_data()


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
