// CADDY_BIN=/path/to/caddy node --test dev/compose/tests/proxy.mjs
import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtemp, readFile, writeFile, rm, open, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { createHash } from "node:crypto";
test(
  "shared origin preserves signed S3 bytes and orders S3 before reserved web paths",
  { skip: !process.env.CADDY_BIN },
  async () => {
    const servers = [],
      root = await mkdtemp(join(tmpdir(), "gamja-proxy-"));
    let processHandle, exited, log;
    async function upstream(name) {
      const server = createServer(async (req, res) => {
        const hash = createHash("sha256");
        for await (const bytes of req) hash.update(bytes);
        res.setHeader("Content-Type", "application/json");
        res.end(
          JSON.stringify({
            name,
            method: req.method,
            url: req.url,
            host: req.headers.host,
            authorization: req.headers.authorization,
            destination: req.headers.destination,
            sha256: hash.digest("hex"),
          }),
        );
      });
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      servers.push(server);
      return server.address().port;
    }
    async function unusedPort() {
      const server = createServer();
      server.listen(0, "127.0.0.1");
      await once(server, "listening");
      const port = server.address().port;
      await new Promise((resolve) => server.close(resolve));
      return port;
    }
    try {
      const auth = await upstream("auth"),
        s3 = await upstream("s3"),
        registry = await upstream("registry"),
        front = await unusedPort();
      const source = await readFile(
        new URL("../../../deploy/docker/proxy/Caddyfile", import.meta.url),
        "utf8",
      );
      const config = source
        .replaceAll("gamja:9400", `127.0.0.1:${auth}`)
        .replaceAll("gamja:9000", `127.0.0.1:${s3}`)
        .replaceAll("gamja:5000", `127.0.0.1:${registry}`)
        .replaceAll("https://localhost:8443", `http://127.0.0.1:${front}`)
        .replace(/^\s*tls internal\s*$/gm, "");
      const file = join(root, "Caddyfile");
      await writeFile(file, config);
      log = await open(join(root, "caddy.log"), "w");
      processHandle = spawn(
        process.env.CADDY_BIN,
        ["run", "--config", file, "--adapter", "caddyfile"],
        {
          stdio: ["ignore", log.fd, log.fd],
          env: {
            ...process.env,
            XDG_DATA_HOME: join(root, "data"),
            XDG_CONFIG_HOME: join(root, "config"),
          },
        },
      );
      exited = once(processHandle, "exit");
      const origin = `http://127.0.0.1:${front}`;
      let ready = false;
      for (let n = 0; n < 100; n++) {
        try {
          if ((await fetch(`${origin}/console/`)).ok) {
            ready = true;
            break;
          }
        } catch {}
        await new Promise((resolve) => setTimeout(resolve, 30));
      }
      assert(ready, "proxy did not start");
      await assert.rejects(stat(join(root, "config", "caddy", "autosave.json")), { code: "ENOENT" });
      for (const [path, expected] of [
        ["/console/x?q=%2F", "auth"],
        ["/auth/session", "auth"],
        ["/sts", "auth"],
        ["/v2/team/app/manifests/latest", "registry"],
        ["/sample/key", "s3"],
        ["/console/key?X-Amz-Algorithm=AWS4-HMAC-SHA256", "s3"],
      ]) {
        const value = await (await fetch(`${origin}${path}`)).json();
        assert.equal(value.name, expected);
        assert.equal(value.url, path);
        assert.equal(value.host, `127.0.0.1:${front}`);
      }
      const path = "/auth/folder/%2Fspecial?partNumber=1&uploadId=abc",
        body = Buffer.from([0, 255, 128, 1, 13, 10]),
        authorization =
          "AWS4-HMAC-SHA256 Credential=KEY/20261115/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=00";
      const value = await (
        await fetch(`${origin}${path}`, {
          method: "PUT",
          headers: { Authorization: authorization },
          body,
        })
      ).json();
      assert.equal(value.name, "s3");
      assert.equal(value.method, "PUT");
      assert.equal(value.url, path);
      assert.equal(value.authorization, authorization);
      assert.equal(
        value.sha256,
        createHash("sha256").update(body).digest("hex"),
      );
      const davBody = '<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>';
      const dav = await (
        await fetch(`${origin}/dav/dataset-7/docs`, {
          method: "PROPFIND",
          headers: {
            Authorization: "Bearer fixture-not-a-secret",
            "Content-Type": "application/xml",
          },
          body: davBody,
        })
      ).json();
      assert.equal(dav.name, "auth");
      assert.equal(dav.method, "PROPFIND");
      assert.equal(dav.authorization, "Bearer fixture-not-a-secret");
      assert.equal(
        dav.sha256,
        createHash("sha256").update(davBody).digest("hex"),
      );
      const rootResponse = await fetch(origin, { redirect: "manual" });
      assert.equal(rootResponse.status, 302);
      assert.equal(rootResponse.headers.get("location"), "/console/");
    } finally {
      if (processHandle) {
        processHandle.kill("SIGTERM");
        await exited;
      }
      await log?.close();
      for (const server of servers) {
        server.closeAllConnections();
        await new Promise((resolve) => server.close(resolve));
      }
      await rm(root, { recursive: true, force: true });
    }
  },
);
