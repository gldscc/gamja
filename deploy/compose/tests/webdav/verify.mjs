// Requires the isolated fixture and macOS mount_webdav. Leaves no mount behind.
import fs from "node:fs/promises";
import path from "node:path";
import crypto from "node:crypto";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
const info = JSON.parse(
  await fs.readFile("/tmp/gamja-dav-mount-fixture.json", "utf8"),
);
const mount = path.join(info.root, "mount"),
  credential = (
    await fs.readFile(path.join(info.root, "credential"), "utf8")
  ).trim();
const headers = {
  Authorization:
    "Basic " + Buffer.from("oidc:" + credential).toString("base64"),
};
let mounted = false;
const result = {
  client: "macOS mount_webdav",
  kernel: execFileSync("/usr/bin/uname", ["-r"], { encoding: "utf8" }).trim(),
  transport: info.transport || "http-loopback",
  authentication: "OIDC-derived expiring credential",
  backend: "native raw-block image",
  checks: {},
};
function attach() {
  execFileSync(
    "/usr/bin/expect",
    [
      path.resolve("deploy/compose/tests/webdav/mount.exp"),
      info.url,
      mount,
      path.join(info.root, "credential"),
    ],
    { stdio: ["ignore", "pipe", "pipe"], timeout: 30000 },
  );
  mounted = true;
}
function detach() {
  if (mounted) {
    execFileSync("/sbin/umount", [mount], {
      stdio: ["ignore", "pipe", "pipe"],
      timeout: 15000,
    });
    mounted = false;
  }
}
const hash = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");
async function request(method, relative, body, extra = {}) {
  const response = await fetch(info.url + relative, {
    method,
    headers: { ...headers, ...extra },
    body,
  });
  const text = await response.text();
  return { status: response.status, text };
}
try {
  attach();
  const table = execFileSync("/sbin/mount", { encoding: "utf8" });
  assert(table.includes("gamja-dav-mount-") && table.includes("(webdav,"));
  result.checks.mounted_webdav = true;
  const folder = path.join(mount, "mounted-client");
  await fs.mkdir(folder);
  const bytes = crypto.randomBytes(192 * 1024 + 37);
  const file = "report-✓.bin";
  await fs.writeFile(path.join(folder, file), bytes);
  assert.equal(hash(await fs.readFile(path.join(folder, file))), hash(bytes));
  await fs.rename(path.join(folder, file), path.join(folder, "renamed.bin"));
  let remote = await fetch(info.url + "mounted-client/renamed.bin", {
    headers,
  });
  assert.equal(remote.status, 200);
  assert.equal(hash(Buffer.from(await remote.arrayBuffer())), hash(bytes));
  result.checks.write_read_rename_server_sha256 = true;
  result.file_sha256 = hash(bytes);
  result.file_bytes = bytes.length;
  const prop =
    '<D:propertyupdate xmlns:D="DAV:" xmlns:T="urn:mount:test"><D:set><D:prop><T:label>mounted data</T:label></D:prop></D:set></D:propertyupdate>';
  let r = await request("PROPPATCH", "mounted-client/renamed.bin", prop, {
    "Content-Type": "application/xml",
  });
  assert.equal(r.status, 207);
  assert(r.text.includes("200 OK"));
  const query =
    '<D:propfind xmlns:D="DAV:" xmlns:T="urn:mount:test"><D:prop><T:label/></D:prop></D:propfind>';
  r = await request("PROPFIND", "mounted-client/renamed.bin", query, {
    Depth: "0",
  });
  assert(r.text.includes("mounted data"));
  result.checks.custom_property = true;
  for (const name of ["collection-source", "collection-target"])
    assert.equal((await request("MKCOL", name)).status, 201);
  assert.equal(
    (await request("PUT", "collection-source/new.txt", "new collection"))
      .status,
    201,
  );
  assert.equal(
    (await request("PUT", "collection-target/old.txt", "old collection"))
      .status,
    201,
  );
  r = await request("COPY", "collection-source", undefined, {
    Destination: info.url + "collection-target",
    Overwrite: "T",
  });
  assert(r.status >= 200 && r.status < 300, JSON.stringify(r));
  assert.equal((await request("GET", "collection-target/old.txt")).status, 404);
  assert.equal(
    (await request("GET", "collection-target/new.txt")).text,
    "new collection",
  );
  result.checks.nonempty_collection_overwrite = true;
  detach();
  execFileSync(
    path.resolve("target/debug/gamja"),
    ["native", "control", info.socket, "restart"],
    { stdio: ["ignore", "pipe", "pipe"], timeout: 20000 },
  );
  for (let n = 0; n < 100; n++) {
    try {
      if (
        (await fetch(info.url, { headers, method: "OPTIONS" })).status === 200
      )
        break;
    } catch {}
    await new Promise((r) => setTimeout(r, 50));
  }
  attach();
  assert.equal(
    hash(await fs.readFile(path.join(mount, "mounted-client/renamed.bin"))),
    hash(bytes),
  );
  result.checks.remount_after_owner_restart_sha256 = true;
  r = await request("PROPFIND", "mounted-client/renamed.bin", query, {
    Depth: "0",
  });
  assert(r.text.includes("mounted data"));
  result.checks.property_after_owner_restart = true;
  await fs.unlink(path.join(mount, "mounted-client/renamed.bin"));
  await fs.rmdir(path.join(mount, "mounted-client"));
  assert.equal(
    (await request("GET", "mounted-client/renamed.bin")).status,
    404,
  );
  result.checks.delete = true;
  detach();
  result.checks.unmounted = true;
  result.completed_at = new Date().toISOString();
  await fs.mkdir("deploy/verification", { recursive: true });
  await fs.writeFile(
    process.env.DAV_REPORT ||
      `deploy/verification/2026-11-15-webdav-${info.transport === "https" ? "https-" : ""}mount.json`,
    JSON.stringify(result, null, 2) + "\n",
  );
  console.log(JSON.stringify(result));
} finally {
  detach();
}
