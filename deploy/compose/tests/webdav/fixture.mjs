// Isolated OIDC + native raw-image fixture; never prints its test credential.
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawn, execFileSync } from "node:child_process";
import { once } from "node:events";
const repo = process.cwd(),
  root = await fs.mkdtemp(path.join(os.tmpdir(), "gamja-dav-mount-"));
const binary = path.join(repo, "target/debug/gamja");
// TLS runs use caller-owned certificates and Caddy; no automatic trust installation.
const tls = process.env.DAV_TLS_CERT && process.env.DAV_TLS_KEY;
if (Boolean(process.env.DAV_TLS_CERT) !== Boolean(process.env.DAV_TLS_KEY))
  throw Error("DAV_TLS_CERT and DAV_TLS_KEY must be supplied together");
const issuerServer = http.createServer();
issuerServer.listen(0, "127.0.0.1");
await once(issuerServer, "listening");
const issuer = `http://127.0.0.1:${issuerServer.address().port}`;
const keys = crypto.generateKeyPairSync("ed25519"),
  jwk = keys.publicKey.export({ format: "jwk" });
issuerServer.on("request", (req, res) => {
  res.setHeader("Content-Type", "application/json");
  res.end(
    JSON.stringify(
      req.url === "/.well-known/openid-configuration"
        ? {
            issuer,
            authorization_endpoint: `${issuer}/authorize`,
            token_endpoint: `${issuer}/token`,
            jwks_uri: `${issuer}/jwks`,
            code_challenge_methods_supported: ["S256"],
          }
        : {
            keys: [{ ...jwk, kid: "mount-fixture", alg: "EdDSA", use: "sig" }],
          },
    ),
  );
});
const reserve = http.createServer();
reserve.listen(0, "127.0.0.1");
await once(reserve, "listening");
const port = reserve.address().port;
await new Promise((r) => reserve.close(r));
const origin = tls
    ? `https://localhost:${process.env.DAV_TLS_PORT || 19443}`
    : `http://127.0.0.1:${port}`,
  socket = path.join(root, "run/native.sock");
const config = `devices=["pool.img"]\ncontrol_socket="run/native.sock"\ndrain_timeout_seconds=20\n[endpoints]\npublic_origin="${origin}"\n[auth]\nbind="127.0.0.1:${port}"\nallow_insecure_loopback=true\n[auth.oidc]\nissuer="${issuer}"\nclient_id="dav-mount"\nallowed_algorithms=["EdDSA"]\n[auth.rbac]\npolicy_csv='''g, groups:operators, role:dav\np, role:dav, shares, get, dataset-7, allow\np, role:dav, files, *, dataset-7/*, allow\n'''\n[console]\nenabled=false\n[nfs]\nbind="127.0.0.1:0"\ndataset=7\ncreate=true\nroot_uid=1000\nroot_gid=1000\nroot_mode=509\n`;
await fs.writeFile(
  path.join(root, "native.toml"),
  tls
    ? config.replace("[auth]", 'trusted_proxy_ips=["127.0.0.1"]\n[auth]')
    : config,
  { mode: 0o600 },
);
execFileSync(
  binary,
  ["native", "create-image", path.join(root, "pool.img"), "268435456"],
  { stdio: ["ignore", "pipe", "pipe"] },
);
const log = await fs.open(path.join(root, "native.log"), "w");
const child = spawn(
  binary,
  ["native", "serve", path.join(root, "native.toml")],
  { stdio: ["ignore", "ignore", log.fd] },
);
const exit = once(child, "exit");
let ready = false;
for (let n = 0; n < 200; n++) {
  try {
    if (
      JSON.parse(
        execFileSync(binary, ["native", "control", socket, "status"], {
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"],
          timeout: 1000,
        }),
      ).ok
    ) {
      ready = true;
      break;
    }
  } catch {}
  if (child.exitCode !== null) break;
  await new Promise((r) => setTimeout(r, 50));
}
if (!ready)
  throw Error(
    `native fixture failed: ${await fs.readFile(path.join(root, "native.log"), "utf8")}`,
  );
let proxy;
let proxyExit;
if (tls) {
  const caddyfile = path.join(root, "Caddyfile");
  await fs.writeFile(
    caddyfile,
    `{\n admin off\n auto_https off\n skip_install_trust\n}\n${origin} {\n bind 127.0.0.1\n tls ${JSON.stringify(path.resolve(process.env.DAV_TLS_CERT))} ${JSON.stringify(path.resolve(process.env.DAV_TLS_KEY))}\n reverse_proxy 127.0.0.1:${port} {\n header_up Host {http.request.hostport}\n header_up X-Forwarded-Proto https\n header_up X-Forwarded-Host {http.request.hostport}\n }\n}\n`,
    { mode: 0o600 },
  );
  proxy = spawn(
    process.env.DAV_CADDY || "caddy",
    ["run", "--config", caddyfile, "--adapter", "caddyfile"],
    {
      stdio: ["ignore", "ignore", log.fd],
      env: {
        ...process.env,
        XDG_DATA_HOME: path.join(root, "caddy/data"),
        XDG_CONFIG_HOME: path.join(root, "caddy/config"),
      },
    },
  );
  proxyExit = once(proxy, "exit");
  let reachable = false;
  for (let n = 0; n < 100; n++) {
    try {
      await fetch(origin, { method: "OPTIONS" });
      reachable = true;
      break;
    } catch {}
    if (proxy.exitCode !== null) break;
    await new Promise((r) => setTimeout(r, 50));
  }
  if (!reachable) {
    child.kill("SIGTERM");
    proxy.kill("SIGTERM");
    throw Error(
      "TLS fixture did not become reachable; check native.log and certificate trust",
    );
  }
}
const encode = (v) => Buffer.from(JSON.stringify(v)).toString("base64url"),
  now = Math.floor(Date.now() / 1000);
const unsigned = `${encode({ alg: "EdDSA", kid: "mount-fixture", typ: "JWT" })}.${encode({ iss: issuer, aud: "dav-mount", sub: "mount-client", groups: ["operators"], iat: now - 1, exp: now + 3600 })}`;
const token = `${unsigned}.${crypto.sign(null, Buffer.from(unsigned), keys.privateKey).toString("base64url")}`;
await fs.writeFile(path.join(root, "token"), token, { mode: 0o600 });
const exchanged = await fetch(origin + "/auth/dav/credentials", {
  method: "POST",
  headers: { Authorization: "Bearer " + token },
});
if (!exchanged.ok) throw Error("DAV credential exchange " + exchanged.status);
const credential = await exchanged.json();
await fs.writeFile(path.join(root, "credential"), credential.password, {
  mode: 0o600,
});
await fs.mkdir(path.join(root, "mount"), { mode: 0o700 });
const info = {
  root,
  origin,
  url: `${origin}/dav/dataset-7/`,
  socket,
  token_file: path.join(root, "token"),
  native_pid: child.pid,
  transport: tls ? "https" : "http-loopback",
  proxy_pid: proxy?.pid,
};
await fs.writeFile("/tmp/gamja-dav-mount-fixture.json", JSON.stringify(info), {
  mode: 0o600,
});
console.log(
  JSON.stringify({ fixture: root, url: info.url, native_pid: child.pid }),
);
let ending = false;
async function stop() {
  if (ending) return;
  ending = true;
  child.kill("SIGTERM");
  await exit;
  if (proxy) {
    proxy.kill("SIGTERM");
    await proxyExit;
  }
  await new Promise((r) => issuerServer.close(r));
  await log.close();
  process.exitCode = 0;
}
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
await exit;
if (!ending) await stop();
