// Caller owns the isolated Lima guest, TLS fixture, and reverse SSH forwarding.
import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";

const info = JSON.parse(
  await fs.readFile("/tmp/gamja-dav-mount-fixture.json", "utf8"),
);
assert.equal(new URL(info.url).protocol, "https:");
assert.equal(new URL(info.url).hostname, "localhost");
assert.equal(new URL(info.url).pathname, "/dav/dataset-7/");
assert(
  process.env.DAV_SSH_CONFIG &&
    process.env.DAV_SSH_HOST &&
    process.env.DAV_CA_FILE,
);
const sshArgs = ["-F", process.env.DAV_SSH_CONFIG, process.env.DAV_SSH_HOST];
const guestRoot = "/run/gamja-dav-https";
const mount = `${guestRoot}/mount`;
function guest(command, input) {
  return execFileSync("ssh", [...sshArgs, command], {
    input,
    encoding: "utf8",
    timeout: 45000,
    stdio: ["pipe", "pipe", "pipe"],
  }).trim();
}
function put(file, bytes) {
  guest(`sudo sh -c 'umask 077; cat > ${file}'`, bytes);
}
const credential = (
  await fs.readFile(path.join(info.root, "credential"), "utf8")
).trim();
const headers = {
  Authorization:
    "Basic " + Buffer.from(`oidc:${credential}`).toString("base64"),
};
const hash = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
const checks = {};
let mounted = false;
function attach() {
  guest(
    `sudo mount -t davfs ${info.url} ${mount} -o conf=${guestRoot}/davfs2.conf`,
  );
  mounted = true;
  assert(
    guest("cat /proc/mounts")
      .split("\n")
      .some((line) => line.includes(` ${mount} `) && line.includes(" fuse ")),
  );
}
function detach() {
  if (mounted) {
    guest(`sudo umount ${mount}`);
    mounted = false;
  }
}
async function request(method, relative, body, extra = {}) {
  const r = await fetch(info.url + relative, {
    method,
    headers: { ...headers, ...extra },
    body,
  });
  return { status: r.status, text: await r.text() };
}
try {
  guest(
    `test ! -e ${guestRoot} && sudo mkdir -m 700 ${guestRoot} && sudo mkdir ${mount}`,
  );
  put(`${guestRoot}/ca.crt`, await fs.readFile(process.env.DAV_CA_FILE));
  // All client trust and credentials live in this disposable guest.
  put("/etc/davfs2/secrets", `${info.url} oidc ${credential}\n`);
  put(
    `${guestRoot}/davfs2.conf`,
    `trust_ca_cert ${guestRoot}/ca.crt\nask_auth 0\ndelay_upload 0\ncache_size 8\n`,
  );
  guest(
    `sudo chmod 755 ${guestRoot} && sudo chmod 644 ${guestRoot}/ca.crt ${guestRoot}/davfs2.conf`,
  );
  let rejected = false;
  try {
    guest(`sudo curl --max-time 5 -sS -o /dev/null ${info.url}`);
  } catch (e) {
    rejected = e.status === 60;
  }
  assert(rejected);
  checks.untrusted_ca_rejected = true;
  assert.equal(
    guest(
      `sudo curl --cacert ${guestRoot}/ca.crt --max-time 5 -sS -o /dev/null -w '%{http_code}' ${info.url}`,
    ),
    "401",
  );
  checks.certificate_chain_verified = true;
  rejected = false;
  try {
    guest(
      `sudo curl --cacert ${guestRoot}/ca.crt --max-time 5 -sS -o /dev/null https://127.0.0.1:${new URL(info.url).port}/dav/`,
    );
  } catch (e) {
    rejected = [35, 60].includes(e.status);
  }
  assert(rejected);
  checks.wrong_hostname_rejected = true;
  rejected = false;
  try {
    execFileSync(
      "openssl",
      [
        "s_client",
        "-connect",
        `localhost:${new URL(info.url).port}`,
        "-servername",
        "localhost",
        "-verify_hostname",
        "wrong.localhost",
        "-verify_return_error",
        "-CAfile",
        process.env.DAV_CA_FILE,
      ],
      { input: "", stdio: ["pipe", "pipe", "pipe"], timeout: 10000 },
    );
  } catch (e) {
    rejected =
      e.status !== 0 && e.stderr.toString().includes("hostname mismatch");
  }
  assert(rejected);
  checks.hostname_validation_with_correct_sni = true;
  attach();
  checks.mounted_webdav = true;
  const bytes = crypto.randomBytes(192 * 1024 + 37);
  guest(`sudo mkdir ${mount}/https-client`);
  put(`${mount}/https-client/report-✓.bin`, bytes);
  assert.equal(
    guest(`sudo sha256sum ${mount}/https-client/report-✓.bin`).split(" ")[0],
    hash(bytes),
  );
  guest(
    `sudo mv ${mount}/https-client/report-✓.bin ${mount}/https-client/renamed.bin`,
  );
  detach(); // davfs2 flushes and releases locks before independent server verification.
  const remote = await fetch(info.url + "https-client/renamed.bin", {
    headers,
  });
  assert.equal(remote.status, 200);
  assert.equal(hash(Buffer.from(await remote.arrayBuffer())), hash(bytes));
  checks.write_read_rename_server_sha256 = true;
  const property =
    '<D:propertyupdate xmlns:D="DAV:" xmlns:T="urn:tls:test"><D:set><D:prop><T:label>HTTPS mounted data</T:label></D:prop></D:set></D:propertyupdate>';
  let r = await request("PROPPATCH", "https-client/renamed.bin", property, {
    "Content-Type": "application/xml",
  });
  assert.equal(r.status, 207);
  assert(r.text.includes("200 OK"));
  checks.custom_property = true;
  for (const name of ["tls-source", "tls-target"])
    assert.equal((await request("MKCOL", name)).status, 201);
  assert.equal(
    (await request("PUT", "tls-source/new.txt", "new collection")).status,
    201,
  );
  assert.equal(
    (await request("PUT", "tls-target/old.txt", "old collection")).status,
    201,
  );
  r = await request("COPY", "tls-source", undefined, {
    Destination: info.url + "tls-target",
    Overwrite: "T",
  });
  assert(r.status >= 200 && r.status < 300);
  assert.equal((await request("GET", "tls-target/old.txt")).status, 404);
  assert.equal(
    (await request("GET", "tls-target/new.txt")).text,
    "new collection",
  );
  checks.nonempty_collection_overwrite = true;
  execFileSync(
    path.resolve("target/debug/gamja"),
    ["native", "control", info.socket, "restart"],
    { stdio: "pipe", timeout: 25000 },
  );
  let ready = false;
  for (let i = 0; i < 100; i++) {
    try {
      if ((await request("OPTIONS", "")).status === 200) {
        ready = true;
        break;
      }
    } catch {}
    await new Promise((r) => setTimeout(r, 50));
  }
  assert(ready);
  attach();
  assert.equal(
    guest(`sudo sha256sum ${mount}/https-client/renamed.bin`).split(" ")[0],
    hash(bytes),
  );
  checks.remount_after_owner_restart_sha256 = true;
  r = await request(
    "PROPFIND",
    "https-client/renamed.bin",
    '<D:propfind xmlns:D="DAV:" xmlns:T="urn:tls:test"><D:prop><T:label/></D:prop></D:propfind>',
    { Depth: "0" },
  );
  assert(r.text.includes("HTTPS mounted data"));
  checks.property_after_owner_restart = true;
  guest(
    `sudo rm ${mount}/https-client/renamed.bin && sudo rmdir ${mount}/https-client`,
  );
  detach();
  assert.equal((await request("GET", "https-client/renamed.bin")).status, 404);
  checks.delete = true;
  checks.unmounted = true;
  const result = {
    client: "Linux davfs2",
    client_version: guest("mount.davfs --version 2>&1 | head -1"),
    kernel: guest("uname -r"),
    transport: "https",
    proxy: "Caddy",
    authentication: "OIDC-derived expiring credential",
    backend: "native raw-block image",
    tls_verification:
      "isolated client CA file; no TLS bypass; host trust unchanged",
    checks,
    file_bytes: bytes.length,
    file_sha256: hash(bytes),
    completed_at: new Date().toISOString(),
  };
  const report =
    process.env.DAV_REPORT ||
    "deploy/verification/2026-11-15-webdav-https-mount.json";
  await fs.writeFile(report, JSON.stringify(result, null, 2) + "\n");
  console.log(JSON.stringify(result));
} finally {
  detach();
}
