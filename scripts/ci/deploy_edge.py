"""#646 deploy assertions: the cluster-mTLS API gateways are reachable only through gamja-edge-data.

Used by deploy.py for the Compose (Caddyfile + rendered services) and Helm (Ingress, edge-data
config, NetworkPolicy) checks, and to run every deployed gamja-edge argv through the real binary.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile

EDGE_BIN = "/usr/local/bin/gamja-edge"
EDGE_DOCKERFILE = Path(__file__).resolve().parents[2] / "deploy" / "docker" / "edge" / "Dockerfile"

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
    for upstream in ("gamja-gw-s3:9000", "gamja-gw-registry:5000", "gamja-gw-webdav:8081", "gamja-console-user:8080", "gamja-console-admin:8080", EDGE_DATA_UPSTREAM):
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
    registry = caddy[caddy.index("(registry) {"):caddy.index("(edge_data) {")]
    if "gamja-gw-registry:5000" not in registry:
        raise SystemExit("Caddyfile (registry) snippet must reverse_proxy gamja-gw-registry:5000")
    for matcher in ("@registry", "@ecr_target", "@ecr_signed"):
        if "import registry" not in caddy_handle_body(caddy, matcher):
            raise SystemExit(f"Caddyfile handle {matcher} must route to gamja-gw-registry")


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


def check_helm_edge_data(render_helm_docs, bin_dir: Path):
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
    check_helm_edge_argv(bin_dir, docs)
    mtls_np = by_id.get(("NetworkPolicy", "test-gamja-cluster-mtls-gateways"))
    if mtls_np is None or mtls_np["spec"]["ingress"] != []:
        raise SystemExit(f"Helm cluster-mtls-gateways without metrics must default-deny ingress, got {mtls_np}")
    no_ingress_docs = render_helm_docs(
        "--set", "networkPolicy.enabled=true",
        "--set", "networkPolicy.metricsCIDRs[0]=10.240.99.0/24",
        "--set", "table.enabled=true",
        "--set", "sqs.enabled=true",
        "--set", "function.enabled=true",
        "--set", "function.internalGatewayAccess.enabled=false",
        "--set", "rdb.enabled=true",
    )
    no_ing_by_id = {(d["kind"], d["metadata"]["name"]): d for d in no_ingress_docs}
    no_ing_mtls = no_ing_by_id.get(("NetworkPolicy", "test-gamja-cluster-mtls-gateways"))
    if no_ing_mtls is None:
        raise SystemExit("Helm must render cluster-mtls-gateways even without ingress or internalGatewayAccess")
    selected = set(no_ing_mtls["spec"]["podSelector"]["matchExpressions"][0]["values"])
    if selected != {"gw-table", "gw-sqs", "gw-function", "gw-rdb"}:
        raise SystemExit(f"Helm cluster-mtls-gateways must select all 4 enabled gateways, got {selected}")
    expected_metrics = [{"from": [{"ipBlock": {"cidr": "10.240.99.0/24"}}], "ports": [{"port": 9090, "protocol": "TCP"}]}]
    if no_ing_mtls["spec"]["ingress"] != expected_metrics:
        raise SystemExit(f"Helm cluster-mtls-gateways with metricsCIDRs must allow only 9090, got {no_ing_mtls['spec']['ingress']}")
    print("Helm edge-data ingress routing (5 hosts -> edge-data, mTLS upstreams, no gateway CIDR trust, real-binary argv) verified.")


def check_edge_argv(bin_dir: Path, label: str, argv: list, env: dict, config: str | None = None):
    """Parse a deployed gamja-edge argv with the real binary, `serve` swapped for `check-config`.

    A static match is not enough: the #646 smoke crash-looped on a correct `serve --role data`
    because the binary dropped `serve`. Running the real parser catches that whole class.
    """
    if not argv or argv[0] != "serve" or "--role" not in argv:
        raise SystemExit(f"{label}: gamja-edge argv must be `serve --role <control|data> [config]`, got {argv}")
    args = list(argv[1:])
    tmp = None
    if config is not None:
        path = next((a for a in args if a.endswith(".toml")), None)
        if path is None:
            raise SystemExit(f"{label}: gamja-edge argv must pass its mounted config path, got {argv}")
        tmp = tempfile.NamedTemporaryFile("w", suffix=".toml", delete=False)
        tmp.write(config)
        tmp.close()
        args[args.index(path)] = tmp.name
    clean = {k: v for k, v in os.environ.items() if not k.startswith("GAMJA_")}
    try:
        result = subprocess.run([str(bin_dir / "gamja-edge"), "check-config", *args],
                                env={**clean, **env}, text=True, capture_output=True)
    finally:
        if tmp is not None:
            os.unlink(tmp.name)
    if result.returncode != 0:
        raise SystemExit(f"{label}: real gamja-edge rejected deployed argv {argv}: {result.stderr.strip()}")


def dockerfile_cmd(path: Path) -> list:
    lines = [line for line in path.read_text().splitlines() if line.startswith("CMD ")]
    if len(lines) != 1:
        raise SystemExit(f"{path}: expected exactly one exec-form CMD, got {lines}")
    return json.loads(lines[0][len("CMD "):])


def check_edge_compose_argv(bin_dir: Path, label: str, services: dict):
    """Every Compose gamja-edge container (command or image CMD) must parse with the real binary."""
    for name, svc in services.items():
        if "gamja-edge" not in str(svc.get("image", "")):
            continue
        entrypoint = svc.get("entrypoint")
        if entrypoint not in (None, [EDGE_BIN]):
            raise SystemExit(f"Compose {label}: {name} must keep the {EDGE_BIN} entrypoint, got {entrypoint}")
        argv = svc.get("command") or dockerfile_cmd(EDGE_DOCKERFILE)
        env = {k: str(v) for k, v in (svc.get("environment") or {}).items() if v is not None}
        check_edge_argv(bin_dir, f"Compose {label} {name}", argv, env)


def check_helm_edge_argv(bin_dir: Path, docs: list):
    """The Helm edge-data container argv must parse with the real binary against its rendered ConfigMap."""
    by_id = {(d["kind"], d["metadata"]["name"]): d for d in docs}
    containers = by_id[("Deployment", "test-gamja-edge-data")]["spec"]["template"]["spec"]["containers"]
    container = next(c for c in containers if c["name"] == "edge-data")
    if container.get("command") != [EDGE_BIN]:
        raise SystemExit(f"Helm edge-data command must be [{EDGE_BIN}], got {container.get('command')}")
    config = by_id[("ConfigMap", "test-gamja-edge-data")]["data"]["edge-data.toml"]
    check_edge_argv(bin_dir, "Helm edge-data", container["args"], {}, config=config)
