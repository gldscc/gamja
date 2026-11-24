#!/usr/bin/env python3
"""Read-only Helm lint/render checks and native configuration validation."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import tomllib

CHART = Path(__file__).resolve().parents[3] / "deploy" / "helm"
RUBY_YAML_JSON = 'require "yaml"; require "json"; puts JSON.generate(YAML.load_stream(STDIN.read).compact)'


def run(args, *, source=None, env=None, ok=True):
    result = subprocess.run(args, input=source, text=True, capture_output=True, env=env)
    if ok and result.returncode:
        raise AssertionError(f"{args}: {result.stderr}\n{result.stdout}")
    return result


def render(values=None, *, ok=True, extra=(), chart=CHART, namespace="storage"):
    with tempfile.TemporaryDirectory(prefix="gamja-helm-") as directory:
        path = Path(directory) / "values.json"
        path.write_text(json.dumps(values or {}))
        result = run(["helm", "template", "test", str(chart), "--namespace", namespace,
                      "--kube-version", "1.29.0", "-f", str(path), *extra], ok=ok)
        if not ok:
            assert result.returncode, f"invalid values unexpectedly rendered: {values}"
            return result.stderr
        return json.loads(run(["ruby", "-e", RUBY_YAML_JSON], source=result.stdout).stdout)


def one(docs, kind):
    matches = [doc for doc in docs if doc["kind"] == kind]
    assert len(matches) == 1, (kind, len(matches))
    return matches[0]


def config(docs):
    return tomllib.loads(one(docs, "ConfigMap")["data"]["native.toml"])


def pod(docs):
    return one(docs, "StatefulSet")["spec"]["template"]["spec"]


def check_daemon(docs):
    stateful = one(docs, "StatefulSet")["spec"]
    assert stateful["replicas"] == 1 and stateful["updateStrategy"] == {"type": "OnDelete"}
    spec = pod(docs)
    assert spec["automountServiceAccountToken"] is False
    assert spec["securityContext"]["seccompProfile"] == {"type": "RuntimeDefault"}
    assert not spec.get("hostNetwork", False) and not spec.get("hostPID", False)
    assert "initContainers" not in spec
    container = spec["containers"][0]
    security = container["securityContext"]
    assert security["allowPrivilegeEscalation"] is False
    assert security["readOnlyRootFilesystem"] is True and security["capabilities"]["drop"] == ["ALL"]
    assert not security.get("privileged", False)
    assert container["command"] == ["/usr/local/bin/gamja"]
    assert container["args"] == ["native", "serve", "/etc/gamja/native.toml"]
    assert container["lifecycle"]["preStop"]["exec"]["command"] == [
        "/usr/local/bin/gamja", "native", "control", "/run/gamja/control/owner.sock", "drain"]
    for name, path in [("startupProbe", "/readyz"), ("readinessProbe", "/readyz"), ("livenessProbe", "/livez")]:
        assert container[name]["httpGet"] == {"path": path, "port": "health"}
    names = [entry["name"] for entry in container["env"]]
    assert len(names) == len(set(names)), "duplicate env names"
    raw = {entry["name"]: entry["value"] for entry in container["env"] if "value" in entry}
    cfg = config(docs)
    if "limits" in cfg:
        assert all(isinstance(value, int) and not isinstance(value, bool) for value in cfg["limits"].values()), "TOML integer fields must not render as scientific floats"
    if "s3" in cfg:
        assert isinstance(cfg["s3"]["max_object_bytes"],int) and isinstance(cfg["s3"]["max_spool_bytes"],int)
    assert cfg["devices"] == json.loads(raw["GAMJA_CONFIG__DEVICES"])
    assert cfg["control_socket"] == raw["GAMJA_CONFIG__CONTROL_SOCKET"]
    assert cfg["health"]["bind"] == raw["GAMJA_CONFIG__HEALTH__BIND"] == "0.0.0.0:9090"
    assert spec["terminationGracePeriodSeconds"] >= int(raw["GAMJA_CONFIG__DRAIN_TIMEOUT_SECONDS"]) + 35
    for volume in spec["volumes"]:
        if "emptyDir" in volume:
            assert volume["emptyDir"].get("medium", "") != "Memory"
    if cfg["devices"][0] == "/var/lib/gamja/data/pool.img":
        assert {"name": "data", "mountPath": "/var/lib/gamja/data"} in container["volumeMounts"]
        assert not any(device["name"] == "data" for device in container.get("volumeDevices", []))
        assert "approval_directory" not in cfg
        assert "GAMJA_CONFIG__APPROVAL_DIRECTORY" not in raw
        assert not any(mount["name"] == "approval" for mount in container["volumeMounts"])
    else:
        assert not any(mount["name"].startswith("data") for mount in container["volumeMounts"])
        assert cfg["approval_directory"] == raw["GAMJA_CONFIG__APPROVAL_DIRECTORY"] == "/var/lib/gamja/approval"
        assert {"name": "approval", "mountPath": "/var/lib/gamja/approval"} in container["volumeMounts"]
    assert not any(doc["kind"] in {"Secret", "Role", "RoleBinding", "ClusterRole", "ServiceAccount", "HorizontalPodAutoscaler"} for doc in docs)
    assert not any("helm.sh/hook" in doc.get("metadata", {}).get("annotations", {}) for doc in docs)
    assert "Job" not in [doc["kind"] for doc in docs]
    assert "client_secret" not in cfg["auth"].get("oidc", {})
    return cfg


def check_with_binary(binary, docs):
    with tempfile.TemporaryDirectory(prefix="gamja-chart-config-") as directory:
        path = Path(directory) / "native.toml"
        path.write_text(one(docs, "ConfigMap")["data"]["native.toml"])
        env = {key: value for key, value in os.environ.items() if not key.startswith("GAMJA_CONFIG__")}
        for entry in pod(docs)["containers"][0]["env"]:
            env[entry["name"]] = entry.get("value", "chart-test-only-secret-value")
        result = run([binary, "native", "check-config", str(path)], env=env)
        assert "no device was opened or formatted" in result.stdout.lower()


def check_block_csi():
    chart = CHART / "charts" / "block-csi"
    values = Path(__file__).with_name("block-values.yaml")
    run(["helm", "lint", "--strict", str(chart), "-f", str(values)])
    rendered = run(["helm", "template", "test", str(chart), "--namespace", "storage", "--kube-version", "1.29.0",
                    "-f", str(values)]).stdout
    docs = json.loads(run(["ruby", "-e", RUBY_YAML_JSON], source=rendered).stdout)
    driver = one(docs, "CSIDriver")
    storage_class = one(docs, "StorageClass")
    assert driver["metadata"]["name"] == storage_class["provisioner"] == "block.gamja.io"
    assert driver["spec"]["attachRequired"] and storage_class["volumeBindingMode"] == "WaitForFirstConsumer"
    claim = one(docs, "PersistentVolumeClaim")
    assert claim["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    assert claim["spec"]["volumeMode"] == "Filesystem"
    controller = one(docs, "Deployment")["spec"]
    assert controller["replicas"] == 1 and controller["strategy"]["type"] == "Recreate"
    assert not any(c.get("securityContext", {}).get("privileged") for c in controller["template"]["spec"]["containers"])
    node = one(docs, "DaemonSet")["spec"]["template"]["spec"]
    assert node["nodeSelector"]["kubernetes.io/os"] == "linux" and not node["automountServiceAccountToken"]
    assert node["hostNetwork"] and node["dnsPolicy"] == "ClusterFirstWithHostNet"
    assert node["containers"][0]["securityContext"]["privileged"]
    assert any(m.get("mountPropagation") == "Bidirectional" for m in node["containers"][0]["volumeMounts"])
    config = one(docs, "ConfigMap")["data"]
    assert set(tomllib.loads(config["node.toml"])) == {
        "socket", "state_directory", "kubelet_root", "credentials"
    }
    assert {m["name"] for m in node["containers"][0]["volumeMounts"]} == {
        "config", "credentials", "plugin", "state", "devices", "kubelet"
    }
    assert {v["name"] for v in node["volumes"]} == {
        "config", "credentials", "plugin", "state", "registration", "kubelet", "devices"
    }
    controller_cfg = tomllib.loads(config["controller.toml"])
    assert controller_cfg["state"] == "/state/controller.img"
    tags = controller_cfg["owners"]
    assert [owner["route"]["shard"] for owner in tags] == [1, 2]
    rejected = run(["helm", "template", "csi", str(chart), "-f", str(values),
                    "--set", "controller.stateStorageClass=gamja-block"], ok=False)
    assert rejected.returncode and "independent Filesystem StorageClass" in rejected.stderr

    csi_values, = json.loads(run(["ruby", "-e", RUBY_YAML_JSON], source=values.read_text()).stdout)
    combined = render({"blockCsi": {**csi_values, "enabled": True}})
    one(combined, "StatefulSet")
    by_identity = {(doc["kind"], doc["metadata"]["name"]): doc for doc in combined}
    for doc in docs:
        assert by_identity[(doc["kind"], doc["metadata"]["name"])] == doc
    assert "controller needs clusterId" in render({"blockCsi": {"enabled": True}}, ok=False)


def check_storage_control(binary):
    chart = CHART.with_name("control-plane")
    client = {"namespace": "storage", "podLabels": {"app.kubernetes.io/component": "owner"}}
    values = {"serverSecret": "control-server", "ingressClients": [client]}
    args = ("--set", "serverSecret=control-server", "--set",
            "ingressClients[0].namespace=storage,ingressClients[0].podLabels.role=gateway")
    run(["helm", "lint", "--strict", str(chart), "--namespace", "authority", *args])
    control = render(values, chart=chart, namespace="authority")
    assert sorted(doc["kind"] for doc in control) == [
        "ConfigMap", "Deployment", "NetworkPolicy", "PersistentVolumeClaim", "Service"]
    claim = one(control, "PersistentVolumeClaim")
    assert claim["spec"]["volumeMode"] == "Filesystem"
    assert claim["spec"]["accessModes"] == ["ReadWriteOncePod"]
    assert claim["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    deployment = one(control, "Deployment")["spec"]
    assert deployment["replicas"] == 1 and deployment["strategy"] == {"type": "Recreate"}
    selector = deployment["selector"]["matchLabels"]
    service = one(control, "Service")["spec"]
    assert service["type"] == "ClusterIP" and service["selector"] == selector
    spec = deployment["template"]["spec"]
    assert spec["automountServiceAccountToken"] is False
    assert spec["securityContext"]["runAsNonRoot"] is True
    assert spec["containers"][0]["image"] == "gamja-control-plane:local"
    assert spec["containers"][0]["args"] == ["serve", "/etc/gamja-control/server.json"]
    assert json.loads(one(control, "ConfigMap")["data"]["server.json"])["state"] == "/state/topology.img"
    assert {v["name"] for v in spec["volumes"]} == {"state", "config", "credentials"}
    secret = next(v["secret"] for v in spec["volumes"] if v["name"] == "credentials")
    assert secret["secretName"] == "control-server"
    assert {item["key"] for item in secret["items"]} == {
        "token", "admin-token", "ca.crt", "tls.crt", "tls.key"}
    policy = one(control, "NetworkPolicy")["spec"]
    assert policy["podSelector"]["matchLabels"] == selector
    assert policy["policyTypes"] == ["Ingress", "Egress"] and policy["egress"] == []
    assert policy["ingress"] == [{
        "from": [{
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "storage"}},
            "podSelector": {"matchLabels": client["podLabels"]},
        }],
        "ports": [{"port": 9444, "protocol": "TCP"}],
    }]
    render(values, chart=chart, namespace="storage", ok=False)
    render({**values, "ingressClients": []}, chart=chart, namespace="authority", ok=False)
    render({**values, "ingressClients": [{**client, "podLabels": {}}]},
           chart=chart, namespace="authority", ok=False)
    render({"controlPlane": {"enabled": True, "serverSecret": "control-server"}}, ok=False)
    render({**values, "blockCsi": {"enabled": True}}, chart=chart, namespace="authority", ok=False)

    gateway = render({"controlPlane": {"clientSecret": "control-client"}, "objectRouting": {"toml": """
[object_routing]
epoch = 1
[[object_routing.datasets]]
dataset = 1
[[object_routing.datasets.ranges]]
start = ""
shard = 0
[[object_routing.datasets.ranges]]
start = "m"
shard = 1
reserved = true
"""}})
    assert not any(doc["kind"] == "Deployment" for doc in gateway)
    assert config(gateway)["control_plane"] == "/etc/gamja-control-client/client.json"
    assert {v["secret"]["secretName"] for v in pod(gateway)["volumes"] if "secret" in v} == {"control-client"}
    check_with_binary(binary, gateway)
    owner = render({"s3": {"enabled": False},
                    "networkPolicy": {"enabled": True},
                    "objectRouting": {"peerSecret": "owner-peer", "ownerServicePort": 19100,
                                      "ingressPeers": [{"podSelector": {"matchLabels": {"io": "gateway"}}}],
                                      "toml": """
[object_routing]
epoch = 1
[object_routing.owner]
bind = "0.0.0.0:19100"
token_file = "/etc/gamja-object-peer/token"
dataset = 1
start = "m"
[object_routing.owner.tls]
ca_file = "/etc/gamja-object-peer/ca.crt"
certificate_file = "/etc/gamja-object-peer/tls.crt"
key_file = "/etc/gamja-object-peer/tls.key"
"""}})
    private = next(doc for doc in owner if doc["kind"] == "Service" and doc["metadata"]["name"].endswith("-object"))
    assert private["spec"]["type"] == "ClusterIP"
    assert private["spec"]["ports"][0]["targetPort"] == "object-rpc"
    assert one(owner, "NetworkPolicy")["spec"]["ingress"] == [{
        "from": [{"podSelector": {"matchLabels": {"io": "gateway"}}}],
        "ports": [{"port": 19100, "protocol": "TCP"}],
    }]
    check_with_binary(binary, owner)


def main():
    binary = os.environ.get("GAMJA_BIN")
    if not binary:
        raise SystemExit("Set GAMJA_BIN or use mise run check helm")
    run(["helm", "lint", "--strict", str(CHART)])
    check_storage_control(binary)
    default = render()
    assert "limits" not in config(default), "default native.limits: {} must omit [limits] for cgroup/RAM auto-sizing"
    assert config(default)["s3"]["stream_buffer_bytes"] == 65536
    assert config(default)["s3"]["stream_buffer_count"] == 2
    check_daemon(default)
    claims = {doc["metadata"]["name"]: doc for doc in default if doc["kind"] == "PersistentVolumeClaim"}
    assert set(claims) == {"test-gamja-data", "test-gamja-approval"}
    claim = claims["test-gamja-data"]
    assert claim["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    assert claim["spec"]["volumeMode"] == "Block"
    assert claim["spec"]["accessModes"] == ["ReadWriteOncePod"]
    assert "storageClassName" not in claim["spec"]
    approval_claim = claims["test-gamja-approval"]
    assert approval_claim["metadata"]["annotations"]["helm.sh/resource-policy"] == "keep"
    assert approval_claim["spec"]["volumeMode"] == "Filesystem"
    assert approval_claim["spec"]["accessModes"] == ["ReadWriteOncePod"]
    assert approval_claim["spec"]["resources"]["requests"]["storage"] == "1Gi"
    assert "storageClassName" not in approval_claim["spec"]
    default_volumes = {volume["name"]: volume for volume in pod(default)["volumes"]}
    assert default_volumes["data"]["persistentVolumeClaim"]["claimName"] == claim["metadata"]["name"]
    assert default_volumes["approval"]["persistentVolumeClaim"]["claimName"] == approval_claim["metadata"]["name"]
    check_with_binary(binary, default)

    explicit_limits = render({"native": {"limits": {"memory_bytes": 20971520, "cache_bytes": 12582912}}})
    assert check_daemon(explicit_limits)["limits"] == {
        "memory_bytes": 20971520, "cache_bytes": 12582912}
    check_with_binary(binary, explicit_limits)

    template = render({"storage": {"claimMode": "template", "storageClass": "", "approvalSize": "2Gi", "approvalStorageClass": "fast-fs"}})
    check_daemon(template)
    template_claim = one(template, "PersistentVolumeClaim")
    assert template_claim["metadata"]["name"] == "test-gamja-approval"
    assert template_claim["spec"]["volumeMode"] == "Filesystem"
    assert template_claim["spec"]["storageClassName"] == "fast-fs"
    assert template_claim["spec"]["resources"]["requests"]["storage"] == "2Gi"
    vct = one(template, "StatefulSet")["spec"]["volumeClaimTemplates"][0]
    assert vct["spec"]["volumeMode"] == "Block" and vct["spec"]["storageClassName"] == ""

    members = render({"storage": {"existingClaim": "already-joined-primary", "existingApprovalClaim": "already-bound-approval", "additionalDevices": [
        {"claimName": "already-joined-second", "devicePath": "/dev/gamja1"}]}})
    cfg = check_daemon(members)
    assert cfg["devices"] == ["/dev/gamja0", "/dev/gamja1"]
    assert pod(members)["containers"][0]["volumeDevices"] == [
        {"name": "data", "devicePath": "/dev/gamja0"}, {"name": "data-1", "devicePath": "/dev/gamja1"}]
    member_volumes = {volume["name"]: volume for volume in pod(members)["volumes"]}
    assert member_volumes["approval"]["persistentVolumeClaim"]["claimName"] == "already-bound-approval"
    assert not any(doc["kind"] == "PersistentVolumeClaim" for doc in members)
    check_with_binary(binary, members)

    block = {"enabled": True, "existingClaim": "block-filesystem",
             "writer": "a1" * 16, "tokenSecretName": "block-auth", "tokenSecretKey": "rpc-token"}
    split = render({"block": block})
    cfg = check_daemon(split)
    assert cfg["storage"]["coordinated_io"] is True
    assert cfg["block"]["bind"] == "127.0.0.1:19080"
    assert "writer" not in cfg["block"]
    assert cfg["block"]["security"] == {"mode": "loopback", "writer": block["writer"]}
    assert cfg["block"]["pool"] == {
        "devices": ["/var/lib/gamja/block/pool.img"], "memory_bytes": 8388608}
    volumes = {volume["name"]: volume for volume in pod(split)["volumes"]}
    assert volumes["block-pool"]["persistentVolumeClaim"]["claimName"] == "block-filesystem"
    assert volumes["block-token"]["secret"]["items"] == [{"key": "rpc-token", "path": "token"}]
    mounts = {volume["name"]: volume for volume in pod(split)["containers"][0]["volumeMounts"]}
    assert mounts["block-pool"]["mountPath"] == "/var/lib/gamja/block"
    assert cfg["block"]["token_file"] == mounts["block-token"]["mountPath"] + "/token"
    offline = tomllib.loads(one(split, "ConfigMap")["data"]["block-owner.toml"])
    assert offline["devices"] == cfg["block"]["pool"]["devices"]
    assert all(port["port"] != 19080 for svc in split if svc["kind"] == "Service"
               for port in svc["spec"].get("ports", []))
    check_with_binary(binary, split)
    assert "limits" not in cfg
    split_explicit = render({"block": block, "native": {"limits": {"memory_bytes": 20971520}}})
    assert check_daemon(split_explicit)["limits"] == {"memory_bytes": 20971520}
    check_with_binary(binary, split_explicit)
    # Without explicit native.limits.memory_bytes, Helm defers sizing to runtime auto-sizing.
    split_auto_large_block = render({"block": {**block, "memoryBytes": 33554432}})
    assert "limits" not in check_daemon(split_auto_large_block)
    render({"block": block, "storage": {"existingClaim": "block-filesystem"}}, ok=False)
    render({"block": {**block, "memoryBytes": 33554432},
            "native": {"limits": {"memory_bytes": 33554432}}}, ok=False)
    render({"block": block, "extraEnv": [
        {"name": "GAMJA_CONFIG__BLOCK__POOL__DEVICES", "value": '["/dev/other"]'}]}, ok=False)

    production = render({"securityContext": {"runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001},
        "auth": {"publicOrigin": "https://gamja.example.com", "trustedProxyIPs": [], "trustedProxyCIDRs": ["10.240.10.0/24"],
                 "oidc": {"issuer": "https://idp.example.com", "clientSecretEnv": "GAMJA_OIDC_CLIENT_SECRET"}},
        "secrets": {"environment": [{"name": "GAMJA_OIDC_CLIENT_SECRET", "secretName": "gamja-oidc", "key": "client-secret"}], "envFrom": ["gamja-config-env"]},
        "extraEnv": [{"name": "GAMJA_CONFIG__S3__BUCKETS", "value": '{"shared":7}'}, {"name": "GAMJA_CONFIG__LIMITS__CACHE_BYTES", "value": "1048576"}, {"name": "GLIBC_TUNABLES", "value": "glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=1048576:glibc.malloc.trim_threshold=131072"}],
        "nfs": {"enabled": True, "allowedPeers": ["10.242.1.25"]},
        "networkPolicy": {"enabled": True, "httpNamespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "ingress-system"}},
                          "httpPodSelector": {"matchLabels": {"app.kubernetes.io/name": "ingress-controller"}}, "nfsCIDRs": ["10.242.1.25/32"]}})
    cfg = check_daemon(production)
    assert cfg["auth"]["trusted_proxy_cidrs"] == ["10.240.10.0/24"]
    assert pod(production)["securityContext"]["runAsNonRoot"] is True
    policy = one(production, "NetworkPolicy")["spec"]["ingress"]
    assert len(policy) == 2 and policy[0]["from"][0]["namespaceSelector"]["matchLabels"]
    assert policy[1]["ports"] == [{"port": 2049, "protocol": "TCP"}]
    env = pod(production)["containers"][0]["env"]
    assert next(entry for entry in env if entry["name"] == "GLIBC_TUNABLES")["value"] == "glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=1048576:glibc.malloc.trim_threshold=131072"
    secret = next(entry for entry in env if entry["name"] == "GAMJA_OIDC_CLIENT_SECRET")
    assert secret["valueFrom"]["secretKeyRef"] == {"name": "gamja-oidc", "key": "client-secret"}
    check_with_binary(binary, production)

    ingress_values = {"ingress": {"enabled": True, "className": "nginx", "tlsSecretName": "existing-tls"},
                      "auth": {"trustedProxyCIDRs": ["10.240.10.0/24"]}}
    ingress = one(render(ingress_values), "Ingress")["spec"]
    assert ingress["ingressClassName"] == "nginx" and ingress["tls"][0]["secretName"] == "existing-tls"
    assert len(ingress["rules"]) == 2
    for rule in ingress["rules"]:
        path = rule["http"]["paths"][0]
        assert path["path"] == "/" and path["pathType"] == "Prefix"
        assert path["backend"]["service"]["port"]["name"] in {"auth", "s3"}

    registry_values = {"registry": {"enabled": True, "trustedProxyCIDRs": ["10.240.10.0/24"],
                        "roles": [{"name": "writer", "enabled": True, "groups_any": ["engineering"],
                                   "repositories": [{"repository": "engineering/*", "pull": True, "push": True}]}]},
                       "ingress": {"enabled": True, "className": "nginx", "tlsSecretName": "existing-tls"},
                       "auth": {"trustedProxyCIDRs": ["10.240.10.0/24"]},
                       "networkPolicy": {"enabled": True, "httpCIDRs": ["10.240.10.0/24"]}}
    registry_docs = render(registry_values)
    registry_config = check_daemon(registry_docs)["registry"]
    assert registry_config["stream_buffer_bytes"] == 65536 and registry_config["stream_buffer_count"] == 2
    assert registry_config["roles"][0]["repositories"][0] == {"repository": "engineering/*", "pull": True, "push": True, "delete": False}
    assert registry_config["work_directory"] == "/var/spool/gamja/registry"
    assert registry_config["trusted_proxy_cidrs"] == ["10.240.10.0/24"]
    assert any(port["name"] == "registry" for port in next(doc for doc in registry_docs if doc["kind"] == "Service" and not doc["metadata"]["name"].endswith("headless"))["spec"]["ports"])
    assert len(one(registry_docs, "Ingress")["spec"]["rules"]) == 3
    assert {"port": 5000, "protocol": "TCP"} in one(registry_docs,"NetworkPolicy")["spec"]["ingress"][0]["ports"]
    check_with_binary(binary, registry_docs)

    deny = render({"networkPolicy": {"enabled": True}})
    assert one(deny, "NetworkPolicy")["spec"]["ingress"] == []
    auth_only = render({"s3": {"enabled": False}, "native": {"drainTimeoutSeconds": 5}, "terminationGracePeriodSeconds": 40})
    assert "s3" not in check_daemon(auth_only)

    formatting = {"daemon": {"enabled": False}, "formatJob": {"enabled": True, "acknowledgeDataDestruction": True, "operationId": "once1"}}
    formatted = render(formatting)
    assert not any(doc["kind"] in {"StatefulSet", "Service", "ConfigMap"} for doc in formatted)
    job = one(formatted, "Job")
    assert job["spec"]["parallelism"] == job["spec"]["completions"] == 1
    assert job["spec"]["backoffLimit"] == 0 and job["spec"]["ttlSecondsAfterFinished"] > 0
    container = job["spec"]["template"]["spec"]["containers"][0]
    assert container["args"] == [
        "native", "format-device", "/dev/gamja0",
        "--approval-directory", "/var/lib/gamja/approval",
        "--destroy-existing-data", "--require-blank-device",
    ]
    assert {"name": "approval", "mountPath": "/var/lib/gamja/approval"} in container["volumeMounts"]
    fmt_volumes = {volume["name"]: volume for volume in job["spec"]["template"]["spec"]["volumes"]}
    assert fmt_volumes["data"]["persistentVolumeClaim"]["claimName"] == claim["metadata"]["name"]
    assert fmt_volumes["approval"]["persistentVolumeClaim"]["claimName"] == approval_claim["metadata"]["name"]
    assert "env" not in container and "envFrom" not in container
    assert job["spec"]["template"]["metadata"]["labels"]["app.kubernetes.io/component"] == "format"
    assert one(default,"StatefulSet")["spec"]["selector"]["matchLabels"]["app.kubernetes.io/component"] == "owner"
    assert "annotations" not in job["metadata"]
    stopped = render({"daemon": {"enabled": False}})
    assert [doc["kind"] for doc in stopped] == ["PersistentVolumeClaim", "PersistentVolumeClaim"]
    block_inspect = render({"daemon": {"enabled": False}, "inspectionJob": {"enabled": True, "operationId": "blk1"}})
    block_inspect_container = one(block_inspect, "Job")["spec"]["template"]["spec"]["containers"][0]
    assert {"name": "approval", "mountPath": "/var/lib/gamja/approval", "readOnly": True} in block_inspect_container["volumeMounts"]

    filesystem = {"volumeMode": "Filesystem", "imageCapacityBytes": 1073741824}
    image = render({"storage": filesystem})
    assert check_daemon(image)["devices"] == ["/var/lib/gamja/data/pool.img"]
    assert one(image, "PersistentVolumeClaim")["spec"]["volumeMode"] == "Filesystem"
    check_with_binary(binary, image)
    init = render({**formatting, "storage": filesystem})
    init_container = one(init, "Job")["spec"]["template"]["spec"]["containers"][0]
    assert init_container["args"] == ["native", "create-image", "/var/lib/gamja/data/pool.img", "1073741824"]
    assert "volumeDevices" not in init_container

    pinned = {
        **filesystem, "expectedPoolId": "ab" * 16,
        "candidateDevices": [{"claimName": "spare", "devicePath": "/dev/gamja-spare"}],
    }
    daemon = render({"storage": pinned})
    cfg = check_daemon(daemon)
    assert cfg["expected_pool_id"] == pinned["expectedPoolId"]
    assert cfg["console"]["join_candidates"] == ["/dev/gamja-spare"]
    assert cfg["devices"] == ["/var/lib/gamja/data/pool.img"]
    check_with_binary(binary, daemon)
    inspection = render({"storage": pinned, "daemon":{"enabled":False}, "inspectionJob":{"enabled":True,"operationId":"check1"}})
    assert not any(doc["kind"] in {"StatefulSet", "Service"} for doc in inspection)
    inspect = one(inspection, "Job")["spec"]["template"]["spec"]["containers"][0]
    assert inspect["args"] == ["native", "inspect-devices", "/etc/gamja/native.toml"]
    assert {"name":"data","mountPath":"/var/lib/gamja/data","readOnly":True} in inspect["volumeMounts"]
    assert "env" not in inspect and "envFrom" not in inspect
    assert inspect["volumeDevices"] == [{"name":"candidate-1","devicePath":"/dev/gamja-spare"}]
    assert config(inspection)["expected_pool_id"] == pinned["expectedPoolId"]
    local = render({"auth": {
        "loopbackOnly": True, "publicOrigin": "http://127.0.0.1:19400",
        "trustedProxyIPs": [], "oidc": {"enabled": False},
        "bootstrapAdminPasswordEnv": "GAMJA_ADMIN_BOOTSTRAP_PASSWORD",
    }, "s3":{"enabled":False}})
    cfg = check_daemon(local)
    assert cfg["auth"]["bind"] == "127.0.0.1:9400"
    assert cfg["auth"]["allow_insecure_loopback"] is True
    assert all(port["name"] != "auth" for port in one(local, "Service")["spec"]["ports"])
    check_with_binary(binary, local)

    invalid = [
        {"replicaCount": 2}, {"replicaCount": 0}, {"terminationGracePeriodSeconds": 94},
        {"native": {"drainTimeoutSeconds": 10}}, {"nfs": {"enabled": True}},
        {"auth": {"mappingFiles": ["s3.json"]}}, {"auth": {"mappingFiles": ["../secret.json"], "mappingConfigMap": "maps"}},
        {"auth": {"trustedProxyIPs": [], "trustedProxyCIDRs": []}},
        {"formatJob": {"enabled": True}},
        {"inspectionJob": {"enabled": True, "operationId": "check1"}},
        {"auth": {"loopbackOnly": True}},
        {"auth": {"publicOrigin": "http://127.0.0.1:19400"}},
        {**formatting, "storage": {"volumeMode": "Filesystem"}},
        {**formatting, "storage": {"expectedPoolId": "ab" * 16}},
        {"storage": {"additionalDevices": [{"claimName": "same", "devicePath": "/dev/a"}],
                     "candidateDevices": [{"claimName": "same", "devicePath": "/dev/b"}]}},
        {"daemon": {"enabled": False}, "formatJob": {"enabled": True}},
        {"daemon": {"enabled": False}, "formatJob": {"enabled": True, "acknowledgeDataDestruction": True}},
        {**formatting, "storage": {"claimMode": "template"}},
        {**formatting, "storage": {"additionalDevices": [{"claimName": "extra", "devicePath": "/dev/gamja1"}]}},
        {"storage": {"additionalDevices": [{"claimName": "other", "devicePath": "/dev/gamja0"}]}},
        {"storage": {"additionalDevices": [{"claimName": "test-gamja-data", "devicePath": "/dev/gamja1"}]}},
        {"extraEnv": [{"name": "GAMJA_CONFIG__DEVICES", "value": '["/dev/wrong"]'}]},
        {"extraEnv": [{"name": "GAMJA_CONFIG__APPROVAL_DIRECTORY", "value": "/tmp/wrong"}]},
        {"storage": {"existingClaim": "same-claim", "existingApprovalClaim": "same-claim"}},
        {"storage": {"existingApprovalClaim": "same-member", "additionalDevices": [{"claimName": "same-member", "devicePath": "/dev/gamja1"}]}},
        {"block": block, "storage": {"existingApprovalClaim": "block-filesystem"}},
        {"block": {**block, "memoryBytes": 33554433}, "native": {"limits": {"memory_bytes": 33554432}}},
        {"extraEnv": [{"name": "GAMJA_CONFIG__AUTH", "value": "{}"}]},
        {"extraEnv": [{"name": "GAMJA_CONFIG__LIMITS", "value": "{}"}, {"name": "GAMJA_CONFIG__LIMITS__CACHE_BYTES", "value": "0"}]},
        {"extraEnv": [{"name": "RUST_LOG", "value": "info"}, {"name": "RUST_LOG", "value": "debug"}]},
        {"extraEnv": [{"name": "GAMJA_OIDC_CLIENT_SECRET", "value": "never-plaintext"}]},
        {"secrets": {"environment": [{"name": "GAMJA_OIDC_CLIENT_SECRET", "secretName": "secret", "key": "key", "value": "never-plaintext"}]}},
        {"secrets": {"environment": [{"name": "GAMJA_CONFIG__AUTH", "secretName": "secret", "key": "key"}]}},
        {"secrets": {"environment": [{"name": "GAMJA_OIDC_CLIENT_SECRET", "secretName": "secret", "key": "a"}, {"name": "GAMJA_OIDC_CLIENT_SECRET_FILE", "secretName": "secret", "key": "b"}]}},
        {"storage": {"claimMode": "template", "additionalDevices": [{"claimName": "data-test-gamja-0", "devicePath": "/dev/gamja1"}]}},
        {"storage": {"additionalDevices": [{"claimName": f"member-{i}", "devicePath": f"/dev/gamja{i}"} for i in range(1,33)]}},
        {"networkPolicy": {"httpNamespaceSelector": {}}}, {"autoscaling": {"enabled": True}},
        {"ingress": {"enabled": True}},
        {"ingress": {"enabled": True, "className": "nginx", "tlsSecretName": "tls"}},
        {**ingress_values, "ingress": {**ingress_values["ingress"], "authHost": "different.example.com"}},
        {**ingress_values, "ingress": {**ingress_values["ingress"], "s3Host": "gamja.example.invalid"}},
        {**ingress_values, "ingress": {**ingress_values["ingress"], "annotations": {"nginx.ingress.kubernetes.io/rewrite-target": "/"}}},
    ]
    for protocol in ["s3", "registry"]:
        for field, value in [("streamBufferBytes",4095),("streamBufferBytes",262145),("streamBufferCount",0),("streamBufferCount",9)]:
            invalid.append({protocol:{field:value}})
    invalid.extend([
        {"registry": {"enabled": True}},
        {"registry": {"enabled": True, "trustedProxyIPs": ["10.0.0.1"]}, "auth": {"oidc": {"enabled": False}}},
        {"registry": {"roles": [{"name": "arn:bad"}]}},
        {"registry": {"enabled": True, "trustedProxyIPs": ["10.0.0.1"], "publicOrigin": "http://registry.test"}},
        {**registry_values, "registry": {**registry_values["registry"], "publicOrigin": "https://different.test"}},
        {**registry_values, "extraEnv": [{"name": "GAMJA_CONFIG__REGISTRY", "value": "{}"}]},
        {**registry_values, "registry": {**registry_values["registry"], "manifestMemoryBytes": 16777216, "maxManifestBytes": 8388608}},
        {**registry_values, "registry": {**registry_values["registry"], "maxPatchBytes": 10737418240}},
        {**registry_values, "registry": {**registry_values["registry"], "maxSpoolBytes": 1024}},
    ])
    for values in invalid:
        render(values, ok=False)
    render({"replicaCount": 2}, ok=False, extra=("--skip-schema-validation",))
    render({}, ok=False, extra=("--kube-version", "1.28.0"))
    render({"formatJob": {"enabled": True}}, ok=False, extra=("--show-only", "templates/format-job.yaml"))
    check_block_csi()
    print(f"Helm owner, authority and CSI checks passed for representative configurations and {len(invalid) + 10} rejection cases; no cluster mutation.")


if __name__ == "__main__":
    main()
