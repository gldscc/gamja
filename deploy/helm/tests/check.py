#!/usr/bin/env python3
"""Read-only Helm lint/render checks and real MSA binary config validation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

DEPLOY = Path(__file__).resolve().parents[2]
HELM_CHART = DEPLOY / "helm"
CTRL_CHART = DEPLOY / "controller"
CSI_CHART = HELM_CHART / "charts" / "csi"
RUBY_YAML_JSON = 'require "yaml"; require "json"; puts JSON.generate(YAML.load_stream(STDIN.read).compact)'


def run(args, *, source=None, env=None, ok=True):
    result = subprocess.run(args, input=source, text=True, capture_output=True, env=env)
    if ok and result.returncode:
        raise AssertionError(f"{args}: {result.stderr}\n{result.stdout}")
    return result


def clean_gamja_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if not k.startswith("GAMJA_")}


def render(values=None, *, ok=True, extra=(), chart=HELM_CHART, namespace="storage"):
    with tempfile.TemporaryDirectory(prefix="gamja-helm-") as directory:
        path = Path(directory) / "values.json"
        path.write_text(json.dumps(values or {}))
        result = run(
            [
                "helm", "template", "test", str(chart),
                "--namespace", namespace,
                "--kube-version", "1.29.0",
                "-f", str(path),
                *extra,
            ],
            ok=ok,
        )
        if not ok:
            assert result.returncode, f"invalid values unexpectedly rendered: {values}"
            return result.stderr
        return json.loads(run(["ruby", "-e", RUBY_YAML_JSON], source=result.stdout).stdout)


def all_of(docs, kind):
    return [doc for doc in docs if doc["kind"] == kind]


def one(docs, kind, *, suffix=None):
    matches = [
        doc for doc in docs
        if doc["kind"] == kind and (suffix is None or doc["metadata"]["name"].endswith(suffix))
    ]
    assert len(matches) == 1, (kind, suffix, [d["metadata"]["name"] for d in matches])
    return matches[0]


def config_map(docs):
    return one(docs, "ConfigMap", suffix="-config")["data"]


def validate_all_msa_configs(bin_dir: Path, docs):
    """Run EVERY standalone MSA binary's real `check-config` against rendered ConfigMap files."""
    data = config_map(docs)
    binary_for_file = {
        "agent.toml": "gamja-agent",
        "console.toml": "gamja-console",
        "gw-s3.toml": "gamja-gw-s3",
        "gw-nfs.toml": "gamja-gw-nfs",
        "gw-registry.toml": "gamja-gw-registry",
        "gw-webdav.toml": "gamja-gw-webdav",
        "gw-table.toml": "gamja-gw-table",
        "gw-sqs.toml": "gamja-gw-sqs",
        "id-vault.toml": "gamja-id",
    }
    env = clean_gamja_env()
    with tempfile.TemporaryDirectory(prefix="gamja-msa-cfg-") as directory:
        for filename, content in data.items():
            binary_name = binary_for_file.get(filename)
            if not binary_name:
                continue
            path = Path(directory) / filename
            path.write_text(content)
            result = run([str(bin_dir / binary_name), "check-config", str(path)], env=env)
            assert "valid" in result.stdout.lower(), (binary_name, result.stdout)
            if filename == "agent.toml":
                assert "no device was opened or formatted" in result.stdout.lower()


def check_controller_chart(bin_dir: Path) -> int:
    client = {"namespace": "storage", "podLabels": {"app.kubernetes.io/part-of": "gamja"}}
    base_values = {"networkPolicy": {"ingressClients": [client]}}
    run([
        "helm", "lint", "--strict", str(CTRL_CHART), "--namespace", "gamja-control",
        "--set", "networkPolicy.ingressClients[0].namespace=storage",
        "--set", r"networkPolicy.ingressClients[0].podLabels.app\.kubernetes\.io/part-of=gamja",
    ])

    # 1. Single-node controller (replicas: 1)
    single = render(base_values, chart=CTRL_CHART, namespace="gamja-control")
    sts1 = one(single, "StatefulSet")["spec"]
    assert sts1["replicas"] == 1
    assert sts1["template"]["spec"]["automountServiceAccountToken"] is False
    assert sts1["template"]["spec"]["securityContext"]["runAsNonRoot"] is True
    assert sts1["template"]["spec"]["securityContext"]["runAsUser"] == 10001
    c1 = sts1["template"]["spec"]["containers"][0]
    assert c1["command"] == ["/usr/local/bin/gamja-controller"]
    assert c1["args"] == ["serve", "/etc/gamja-controller/controller-0.json"]
    assert {p["containerPort"] for p in c1["ports"]} == {7443, 9090}
    svcs1 = all_of(single, "Service")
    assert len(svcs1) == 2
    assert any(s["spec"].get("clusterIP") == "None" for s in svcs1)
    assert any(s["spec"].get("type") == "ClusterIP" for s in svcs1)
    np1 = one(single, "NetworkPolicy")["spec"]
    assert np1["policyTypes"] == ["Ingress", "Egress"]
    assert np1["egress"] == []

    cm1 = one(single, "ConfigMap")["data"]
    assert list(cm1.keys()) == ["controller-0.json"]
    with tempfile.TemporaryDirectory(prefix="gamja-ctrl-cfg-") as d:
        p = Path(d) / "controller-0.json"
        p.write_text(cm1["controller-0.json"])
        run([str(bin_dir / "gamja-controller"), "check-config", str(p)])

    # 2. 3-Node Quorum HA controller (replicas: 3)
    ha = render({**base_values, "replicas": 3}, chart=CTRL_CHART, namespace="gamja-control")
    sts3 = one(ha, "StatefulSet")["spec"]
    assert sts3["replicas"] == 3
    cm3 = one(ha, "ConfigMap")["data"]
    assert sorted(cm3.keys()) == ["controller-0.json", "controller-1.json", "controller-2.json"]
    np3 = one(ha, "NetworkPolicy")["spec"]
    assert len(np3["egress"]) == 2  # peer :7443 mesh + DNS :53
    with tempfile.TemporaryDirectory(prefix="gamja-ctrl-ha-") as d:
        for name, content in cm3.items():
            parsed = json.loads(content)
            assert len(parsed["peers"]) == 2
            p = Path(d) / name
            p.write_text(content)
            run([str(bin_dir / "gamja-controller"), "check-config", str(p)])

    # 3. Controller rejection matrix
    ctrl_invalid = [
        {**base_values, "replicas": 2},
        {**base_values, "replicas": 0},
        {**base_values, "replicas": 4},
        {"networkPolicy": {"enabled": True, "ingressClients": []}},
        {"networkPolicy": {"enabled": True, "ingressClients": [{"namespace": "storage", "podLabels": {}}]}},
        {**base_values, "groupId": "00000000000000000000000000000000"},
        {**base_values, "ports": {"rpc": 9090, "metrics": 9090}},
        {**base_values, "consensus": {"heartbeatIntervalMs": 2000, "electionTimeoutMinMs": 1200, "electionTimeoutMaxMs": 2400}},
    ]
    for bad in ctrl_invalid:
        render(bad, chart=CTRL_CHART, namespace="gamja-control", ok=False)
    return len(ctrl_invalid)


def check_csi_chart(bin_dir: Path) -> int:
    values = Path(__file__).with_name("block-values.yaml")
    run(["helm", "lint", "--strict", str(CSI_CHART), "-f", str(values)])
    rendered = run([
        "helm", "template", "test", str(CSI_CHART),
        "--namespace", "storage", "--kube-version", "1.29.0", "-f", str(values),
    ]).stdout
    docs = json.loads(run(["ruby", "-e", RUBY_YAML_JSON], source=rendered).stdout)

    driver = one(docs, "CSIDriver")
    sc = one(docs, "StorageClass")
    assert driver["metadata"]["name"] == sc["provisioner"] == "block.gamja.io"
    assert driver["spec"]["attachRequired"] and sc["volumeBindingMode"] == "WaitForFirstConsumer"
    claim = one(docs, "PersistentVolumeClaim")
    assert claim["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    assert claim["spec"]["volumeMode"] == "Filesystem"
    controller = one(docs, "Deployment")["spec"]
    assert controller["replicas"] == 1 and controller["strategy"]["type"] == "Recreate"
    csi_container = controller["template"]["spec"]["containers"][0]
    assert csi_container["image"] == "ghcr.io/gldscc/gamja-csi:0.2.0"
    assert not any(c.get("securityContext", {}).get("privileged") for c in controller["template"]["spec"]["containers"])

    node = one(docs, "DaemonSet")["spec"]["template"]["spec"]
    assert node["nodeSelector"]["kubernetes.io/os"] == "linux" and not node["automountServiceAccountToken"]
    assert node["hostNetwork"] and node["dnsPolicy"] == "ClusterFirstWithHostNet"
    assert node["containers"][0]["securityContext"]["privileged"]
    assert any(m.get("mountPropagation") == "Bidirectional" for m in node["containers"][0]["volumeMounts"])

    cm = one(docs, "ConfigMap")["data"]
    node_cfg = tomllib.loads(cm["node.toml"])
    assert set(node_cfg) == {"socket", "state_directory", "kubelet_root", "credentials"}
    assert "token" not in node_cfg["credentials"]  # pure SPIFFE mTLS default!
    ctrl_cfg = tomllib.loads(cm["controller.toml"])
    assert "token" not in ctrl_cfg["credentials"]
    assert "control_plane" not in ctrl_cfg
    assert ctrl_cfg["state"] == "/state/controller.img"
    assert [owner["route"]["shard"] for owner in ctrl_cfg["owners"]] == [1, 2]
    assert [owner["route"]["address"] for owner in ctrl_cfg["owners"]] == ["192.0.2.11:7000", "192.0.2.12:7000"]

    # Real `gamja-csi check-config controller` validation!
    with tempfile.TemporaryDirectory(prefix="gamja-csi-cfg-") as d:
        p = Path(d) / "controller.toml"
        p.write_text(cm["controller.toml"])
        run([str(bin_dir / "gamja-csi"), "check-config", "controller", str(p)])

    rejected = run(
        ["helm", "template", "csi", str(CSI_CHART), "-f", str(values), "--set", "controller.stateStorageClass=gamja-block"],
        ok=False,
    )
    assert rejected.returncode and "independent Filesystem StorageClass" in rejected.stderr

    # Embedded subchart parity inside `deploy/helm` (`csi.enabled: true`)
    csi_values, = json.loads(run(["ruby", "-e", RUBY_YAML_JSON], source=values.read_text()).stdout)
    combined = render({"csi": {**csi_values, "enabled": True}})
    one(combined, "StatefulSet", suffix="-agent")
    by_identity = {(doc["kind"], doc["metadata"]["name"]): doc for doc in combined}
    for doc in docs:
        assert by_identity[(doc["kind"], doc["metadata"]["name"])] == doc
    assert "controller needs clusterId" in render({"csi": {"enabled": True}}, ok=False)
    return 2


def check_agent_pod_security(docs):
    sts = one(docs, "StatefulSet", suffix="-agent")["spec"]
    assert sts["updateStrategy"] == {"type": "OnDelete"}
    spec = sts["template"]["spec"]
    assert spec["automountServiceAccountToken"] is False
    assert spec["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    assert not spec.get("hostNetwork", False) and not spec.get("hostPID", False)
    c = spec["containers"][0]
    sec = c["securityContext"]
    assert sec["allowPrivilegeEscalation"] is False
    assert sec["readOnlyRootFilesystem"] is True and sec["capabilities"]["drop"] == ["ALL"]
    assert c["command"] == ["/usr/local/bin/gamja-agent"]
    assert c["args"] == ["serve", "/etc/gamja/agent.toml"]
    assert {p["containerPort"] for p in c["ports"]} == {7000, 9090}
    for probe, path in [("startupProbe", "/readyz"), ("readinessProbe", "/readyz"), ("livenessProbe", "/livez")]:
        assert c[probe]["httpGet"] == {"path": path, "port": "metrics"}
    assert not any(d["kind"] in {"Secret", "Role", "RoleBinding", "ClusterRole", "ServiceAccount", "HorizontalPodAutoscaler"} for d in docs)
    assert not any("helm.sh/hook" in d.get("metadata", {}).get("annotations", {}) for d in docs)
    return tomllib.loads(config_map(docs)["agent.toml"])


def main():
    bin_dir_raw = os.environ.get("GAMJA_BIN_DIR")
    if not bin_dir_raw:
        raise SystemExit("Set GAMJA_BIN_DIR or use `mise run check deploy helm`")
    bin_dir = Path(bin_dir_raw).resolve()

    run(["helm", "lint", "--strict", str(HELM_CHART)])
    ctrl_rejections = check_controller_chart(bin_dir)

    # 1. Default MSA release: self-contained raw Block (single PVC) + Pod cgroup auto-sizing + agent/console/gw-s3
    default = render()
    agent_cfg = check_agent_pod_security(default)
    assert "limits" not in agent_cfg, "default agent.limits: {} must omit [limits] for Pod cgroup auto-sizing"
    assert agent_cfg["devices"] == ["/dev/gamja0"]
    assert "approval_directory" not in agent_cfg, "default raw Block must omit approval_directory"
    claims = {doc["metadata"]["name"]: doc for doc in all_of(default, "PersistentVolumeClaim")}
    assert set(claims) == {"test-gamja-data"}
    assert claims["test-gamja-data"]["spec"]["volumeMode"] == "Block"
    assert claims["test-gamja-data"]["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    # Verify stateless Deployments exist and run non-root 10001
    for comp in ("console", "gw-s3"):
        dep = one(default, "Deployment", suffix=f"-{comp}")["spec"]["template"]["spec"]
        assert dep["securityContext"]["runAsNonRoot"] is True
        assert dep["securityContext"]["runAsUser"] == 10001
        assert dep["automountServiceAccountToken"] is False
    validate_all_msa_configs(bin_dir, default)

    # 2. Explicit elastic memory override
    explicit_limits = render({"agent": {"limits": {"memory_bytes": 20971520, "cache_bytes": 12582912}}})
    assert check_agent_pod_security(explicit_limits)["limits"] == {
        "memory_bytes": 20971520, "cache_bytes": 12582912,
    }
    validate_all_msa_configs(bin_dir, explicit_limits)

    # 3. Direct single-node bypass mode (zero controller!)
    direct = render({"connection": {"mode": "direct", "directTlsSecret": "gamja-direct-tls"}})
    direct_agent = check_agent_pod_security(direct)
    assert direct_agent["tls_dir"] == "/etc/gamja/tls"
    assert "cluster" not in direct_agent
    direct_s3 = tomllib.loads(config_map(direct)["gw-s3.toml"])
    assert direct_s3["bootstrap"]["agent_addr"] == "test-gamja-agent:7000"
    validate_all_msa_configs(bin_dir, direct)

    # 4. 3-node HA agents with template VCTs (self-contained single data VCT)
    ha_agents = render({"agent": {"replicaCount": 3}, "storage": {"claimMode": "template", "storageClass": "fast-block"}})
    sts_ha = one(ha_agents, "StatefulSet", suffix="-agent")["spec"]
    assert sts_ha["replicas"] == 3
    assert len(sts_ha["volumeClaimTemplates"]) == 1  # single self-contained data VCT
    validate_all_msa_configs(bin_dir, ha_agents)

    # 5. Additional + candidate raw devices + expectedPoolId
    members = render({
        "storage": {
            "existingClaim": "primary-pvc",
            "existingApprovalClaim": "approval-pvc",
            "expectedPoolId": "ab" * 16,
            "additionalDevices": [{"claimName": "member-1", "devicePath": "/dev/gamja1"}],
            "candidateDevices": [{"claimName": "spare-1", "devicePath": "/dev/gamja-spare"}],
        }
    })
    mem_cfg = check_agent_pod_security(members)
    assert mem_cfg["devices"] == ["/dev/gamja0", "/dev/gamja1"]
    assert mem_cfg["join_candidates"] == ["/dev/gamja-spare"]
    assert mem_cfg["expected_pool_id"] == "ab" * 16
    assert mem_cfg["approval_directory"] == "/var/lib/gamja/approval"
    assert not all_of(members, "PersistentVolumeClaim")
    validate_all_msa_configs(bin_dir, members)

    # 6. Full Production 2-Zone MSA stack: S3 + NFS + Registry + WebDAV + Console + Ingress + 2-Zone NetworkPolicy
    production = render({
        "agent": {
            "securityContext": {"runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001},
            "extraEnv": [{"name": "GLIBC_TUNABLES", "value": "glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=1048576:glibc.malloc.trim_threshold=131072"}],
        },
        "auth": {
            "publicOrigin": "https://gamja.example.com",
            "trustedProxyIPs": [],
            "trustedProxyCIDRs": ["10.240.10.0/24"],
            "oidc": {"issuer": "https://idp.example.com", "clientSecretEnv": "GAMJA_OIDC_CLIENT_SECRET"},
            "authz": {"bootstrapConfigMap": "authz-bootstrap", "bootstrapFile": "bootstrap.json", "securityMaxStalenessSecs": 90},
        },
        "secrets": {
            "environment": [{"name": "GAMJA_OIDC_CLIENT_SECRET", "secretName": "gamja-oidc", "key": "client-secret"}],
            "envFrom": ["gamja-extra-env"],
        },
        "nfs": {"enabled": True, "allowedPeers": ["10.242.1.25/32"]},
        "registry": {
            "enabled": True,
            "publicOrigin": "https://registry.example.com",
            "trustedProxyCIDRs": ["10.240.10.0/24"],
        },
        "webdav": {"enabled": True},
        "table": {"enabled": True},
        "sqs": {"enabled": True},
        "ingress": {
            "enabled": True,
            "className": "nginx",
            "consoleHost": "gamja.example.com",
            "s3Host": "s3.gamja.example.com",
            "registryHost": "registry.example.com",
            "tableHost": "table.gamja.example.com",
            "sqsHost": "sqs.gamja.example.com",
            "tlsSecretName": "gamja-tls",
        },
        "networkPolicy": {
            "enabled": True,
            "httpNamespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ingress-system"}},
            "httpPodSelector": {"matchLabels": {"app.kubernetes.io/name": "ingress-controller"}},
            "nfsCIDRs": ["10.242.1.25/32"],
            "metricsCIDRs": ["10.240.99.0/24"],
        },
    })
    check_agent_pod_security(production)
    assert set(config_map(production)) == {
        "agent.toml", "console.toml", "gw-s3.toml", "gw-nfs.toml", "gw-registry.toml", "gw-webdav.toml", "gw-table.toml", "gw-sqs.toml",
    }
    for comp in ("console", "gw-s3", "gw-nfs", "gw-registry", "gw-webdav", "gw-table", "gw-sqs"):
        one(production, "Deployment", suffix=f"-{comp}")
        one(production, "Service", suffix=f"-{comp}")
    # Verify Ingress exposes ONLY HTTP gateways/console — NEVER agent:7000, controller:7443, or nfs:2049
    ing = one(production, "Ingress")["spec"]
    backend_services = {
        path["backend"]["service"]["name"]
        for rule in ing["rules"]
        for path in rule["http"]["paths"]
    }
    assert backend_services == {
        "test-gamja-console", "test-gamja-gw-s3", "test-gamja-gw-registry", "test-gamja-gw-webdav", "test-gamja-gw-table", "test-gamja-gw-sqs",
    }
    # Verify 2-Zone NetworkPolicy: agent-internal NEVER allows ingress-system!
    agent_np = one(production, "NetworkPolicy", suffix="-agent-internal")["spec"]
    assert all(
        "ingress-system" not in json.dumps(rule)
        for rule in agent_np["ingress"]
    ), "Zone 2 agent NetworkPolicy must NEVER allow external HTTP ingress"
    assert agent_np["ingress"][0]["ports"] == [{"port": 7000, "protocol": "TCP"}]
    public_np = one(production, "NetworkPolicy", suffix="-public-http")["spec"]
    assert {p["port"] for p in public_np["ingress"][0]["ports"]} == {8080, 9000, 5000, 8081, 8000, 8085}
    nfs_np = one(production, "NetworkPolicy", suffix="-gw-nfs")["spec"]
    assert nfs_np["ingress"][0]["ports"] == [{"port": 2049, "protocol": "TCP"}]
    validate_all_msa_configs(bin_dir, production)
    for gw_toml in ("gw-s3.toml", "gw-nfs.toml", "gw-registry.toml", "gw-webdav.toml", "gw-table.toml", "gw-sqs.toml"):
        gw_cfg = tomllib.loads(config_map(production)[gw_toml])
        assert gw_cfg["authz"] == {
            "bootstrap_file": "/etc/gamja/authz/bootstrap.json",
            "security_max_staleness_secs": 90,
        }, (gw_toml, gw_cfg.get("authz"))

    # 7. Filesystem profile + formatJob + inspectionJob (using slim CLI `gamja storage ...`)
    filesystem = {"volumeMode": "Filesystem", "accessMode": "ReadWriteOnce", "imageCapacityBytes": 1073741824}
    fs_docs = render({"storage": filesystem})
    fs_agent = check_agent_pod_security(fs_docs)
    assert fs_agent["devices"] == ["/var/lib/gamja/data/pool.img"]
    assert "approval_directory" not in fs_agent
    validate_all_msa_configs(bin_dir, fs_docs)

    fmt_block = render({
        "daemon": {"enabled": False},
        "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "init01"},
    })
    assert not all_of(fmt_block, "StatefulSet") and not all_of(fmt_block, "Deployment")
    job_blk = one(fmt_block, "Job")["spec"]["template"]["spec"]["containers"][0]
    assert job_blk["command"] == ["/usr/local/bin/gamja"]
    assert job_blk["args"] == [
        "storage", "format-device", "/dev/gamja0",
        "--destroy-existing-data", "--require-blank-device",
    ]

    legacy_block = render({
        "daemon": {"enabled": False},
        "storage": {"legacyApprovalPvc": True},
        "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "init01leg"},
    })
    assert "test-gamja-approval" in {
        doc["metadata"]["name"] for doc in all_of(legacy_block, "PersistentVolumeClaim")
    }
    legacy_job = one(legacy_block, "Job")["spec"]["template"]["spec"]["containers"][0]
    assert legacy_job["args"] == [
        "storage", "format-device", "/dev/gamja0",
        "--approval-directory", "/var/lib/gamja/approval",
        "--destroy-existing-data", "--require-blank-device",
    ]

    fmt_fs = render({
        "daemon": {"enabled": False},
        "storage": filesystem,
        "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "init02"},
    })
    job_fs = one(fmt_fs, "Job")["spec"]["template"]["spec"]["containers"][0]
    assert job_fs["args"] == ["storage", "create-image", "/var/lib/gamja/data/pool.img", "1073741824"]

    insp = render({
        "daemon": {"enabled": False},
        "inspectionJob": {"enabled": True, "operationId": "chk01"},
    })
    job_insp = one(insp, "Job")["spec"]["template"]["spec"]["containers"][0]
    assert job_insp["args"] == ["storage", "inspect-devices", "/etc/gamja/agent.toml"]

    # 8. Local loopback console profile (`deploy/helm/profiles/local-console.yaml`)
    local_profile = HELM_CHART / "profiles" / "local-console.yaml"
    local_docs = render({"s3": {"enabled": False}}, extra=("-f", str(local_profile)))
    assert not [s for s in all_of(local_docs, "Service") if s["metadata"]["name"].endswith("-console")]
    validate_all_msa_configs(bin_dir, local_docs)

    # 9. Main chart rejection matrix
    ingress_base = {
        "ingress": {"enabled": True, "className": "nginx", "tlsSecretName": "tls"},
        "auth": {"trustedProxyCIDRs": ["10.240.10.0/24"]},
    }
    invalid = [
        {"agent": {"replicaCount": 2}},
        {"agent": {"replicaCount": 0}},
        {"agent": {"replicaCount": 3}},  # requires storage.claimMode=template
        {"agent": {"terminationGracePeriodSeconds": 94}},
        {"agent": {"rpcPort": 9090, "metricsPort": 9090}},
        {"connection": {"mode": "cluster", "controllerSeeds": []}},
        {"connection": {"mode": "direct", "directTlsSecret": ""}},
        {"s3": {"drainTimeoutSeconds": 10}},  # < requestTimeoutSeconds + 2
        {"s3": {"maxSpoolBytes": 1024}},  # < maxObjectBytes
        {"nfs": {"enabled": True}},  # missing allowedPeers
        {"auth": {"authz": {"bootstrapFile": "bootstrap.json"}}},
        {"auth": {"authz": {"bootstrapFile": "../escape.json", "bootstrapConfigMap": "authz-bootstrap"}}},
        {"auth": {"authz": {"securityMaxStalenessSecs": 0}}},
        {"auth": {"trustedProxyIPs": [], "trustedProxyCIDRs": []}},
        {"auth": {"publicOrigin": "http://127.0.0.1:8080"}},
        {"console": {"loopbackOnly": True}},
        {"console": {"loopbackOnly": True}, "webdav": {"enabled": True}},
        {"formatJob": {"enabled": True}},
        {"daemon": {"enabled": False}, "formatJob": {"enabled": True}},
        {"daemon": {"enabled": False}, "formatJob": {"enabled": True, "acknowledgeDataDestruction": True}},
        {"daemon": {"enabled": False}, "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "x1"}, "storage": {"volumeMode": "Filesystem"}},
        {"daemon": {"enabled": False}, "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "x2"}, "storage": {"claimMode": "template"}},
        {"daemon": {"enabled": False}, "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "x3"}, "storage": {"expectedPoolId": "ab" * 16}},
        {"inspectionJob": {"enabled": True, "operationId": "check1"}},
        {"storage": {"expectedPoolId": "00" * 16}},
        {"storage": {"existingClaim": "same", "existingApprovalClaim": "same"}},
        {"storage": {"additionalDevices": [{"claimName": "other", "devicePath": "/dev/gamja0"}]}},
        {"storage": {"additionalDevices": [{"claimName": "dup", "devicePath": "/dev/a"}], "candidateDevices": [{"claimName": "dup", "devicePath": "/dev/b"}]}},
        {"extraEnv": [{"name": "GAMJA_OIDC_CLIENT_SECRET", "value": "never-plaintext"}]},
        {"extraEnv": [{"name": "RUST_LOG", "value": "info"}, {"name": "RUST_LOG", "value": "debug"}]},
        {"secrets": {"environment": [{"name": "TOK", "secretName": "s", "key": "a"}, {"name": "TOK_FILE", "secretName": "s", "key": "b"}]}},
        {"ingress": {"enabled": True}},
        {"ingress": {"enabled": True, "className": "nginx", "tlsSecretName": "tls"}},
        {**ingress_base, "ingress": {**ingress_base["ingress"], "consoleHost": "wrong.example.com"}},
        {**ingress_base, "ingress": {**ingress_base["ingress"], "s3Host": "gamja.example.invalid"}},
        {**ingress_base, "ingress": {**ingress_base["ingress"], "annotations": {"nginx.ingress.kubernetes.io/rewrite-target": "/"}}},
        {"registry": {"enabled": True}},
        {"registry": {"enabled": True, "trustedProxyCIDRs": ["10.0.0.0/8"]}, "auth": {"oidc": {"enabled": False}}},
        {"registry": {"enabled": True, "trustedProxyCIDRs": ["10.0.0.0/8"], "manifestMemoryBytes": 8388608, "maxManifestBytes": 4194304}},
        {"registry": {"enabled": True, "trustedProxyCIDRs": ["10.0.0.0/8"], "maxPatchBytes": 10737418240}},
        {"registry": {"enabled": True, "trustedProxyCIDRs": ["10.0.0.0/8"], "maxSpoolBytes": 1024}},
    ]
    for proto in ("s3", "registry"):
        for field, val in [("streamBufferBytes", 4095), ("streamBufferBytes", 262145), ("streamBufferCount", 0), ("streamBufferCount", 9)]:
            invalid.append({proto: {field: val}})
    for bad in invalid:
        render(bad, ok=False)
    render({"agent": {"replicaCount": 2}}, ok=False, extra=("--skip-schema-validation",))
    render({}, ok=False, extra=("--kube-version", "1.28.0"))
    render({"formatJob": {"enabled": True}}, ok=False, extra=("--show-only", "templates/format-job.yaml"))

    csi_rejections = check_csi_chart(bin_dir)
    total_rejections = ctrl_rejections + len(invalid) + 3 + csi_rejections
    print(
        f"Helm deploy/controller, deploy/helm (MSA) & charts/csi passed lint, render, real binary "
        f"check-config, and {total_rejections} rejection cases; no cluster mutation."
    )


if __name__ == "__main__":
    main()
