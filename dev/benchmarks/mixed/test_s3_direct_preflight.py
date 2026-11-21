from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from urllib.parse import parse_qs, urlsplit

from s3_direct_preflight import KEYS, ROLES, PublicClient, Role, TraceWindows, preflight, s3


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    @property
    def role(self):
        return self.server.role

    def response(self, body, **headers):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def request_body(self):
        return self.rfile.read(int(self.headers["Content-Length"]))

    def note(self, role, operation):
        with self.server.logs[role].open("a") as log:
            log.write(f"io_request class=s3 op={operation}\n")

    def verify_signature(self, body):
        assert self.headers["Host"] == self.server.endpoint
        assert self.headers["x-amz-security-token"] == f"private-token-{self.role}"
        assert self.headers["Authorization"].startswith(f"AWS4-HMAC-SHA256 Credential={self.role}/")
        assert self.headers["x-amz-content-sha256"] == hashlib.sha256(body).hexdigest()

    def do_POST(self):
        assert self.path == "/sts"
        form = parse_qs(self.request_body().decode())
        assert form["Action"] == ["AssumeRoleWithWebIdentity"]
        assert form["WebIdentityToken"] == [f"private-identity-{self.role}"]
        expiry = (datetime.now(timezone.utc) + timedelta(minutes=15)).isoformat()
        self.response((f"<Response><AccessKeyId>{self.role}</AccessKeyId>"
                       f"<SecretAccessKey>private-secret-{self.role}</SecretAccessKey>"
                       f"<SessionToken>private-token-{self.role}</SessionToken>"
                       f"<Expiration>{expiry}</Expiration></Response>").encode())

    def route(self, key):
        owner = "left" if key < "m" else "right"
        if owner != self.role:
            self.note(owner, "other")

    def do_PUT(self):
        body = self.request_body()
        self.verify_signature(body)
        key = urlsplit(self.path).path.removeprefix("/objects/")
        assert key in KEYS.values()
        self.route(key)
        self.server.objects[key] = (body, self.headers["x-amz-meta-bench-path"])
        self.note(self.role, "put")
        self.response(b"")

    def do_GET(self):
        self.verify_signature(b"")
        url = urlsplit(self.path)
        self.note(self.role, "get")
        if url.path == "/objects":
            keys = sorted(self.server.objects)
            query = parse_qs(url.query)
            token = query.get("continuation-token")
            if token is not None:
                assert token == [f"{self.role}+/"]
                keys = keys[1:]
            truncated = len(keys) > 1 and "max-keys" in query
            if truncated:
                keys = keys[:1]
            result = f"<List><IsTruncated>{str(truncated).lower()}</IsTruncated>"
            if truncated:
                result += f"<NextContinuationToken>{self.role}+/</NextContinuationToken>"
            result += "".join(f"<Contents><Key>{key}</Key></Contents>" for key in keys) + "</List>"
            self.response(result.encode())
        else:
            key = url.path.removeprefix("/objects/")
            self.route(key)
            body, mode = self.server.objects[key]
            etag = '"' + hashlib.md5(body, usedforsecurity=False).hexdigest() + '"'
            self.response(body, Etag=etag, **{"x-amz-meta-bench-path": mode})


class DirectPreflightTests(unittest.TestCase):
    def test_signed_dual_public_roles_share_namespace_and_have_zero_or_one_owner_hop(self):
        with TemporaryDirectory() as temporary, ExitStack() as cleanup:
            root = Path(temporary)
            logs = {role: root / f"{role}.log" for role in ROLES}
            for log in logs.values():
                log.touch()
            objects = {}
            endpoints = {}
            for role in ROLES:
                server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
                server.role = role
                server.objects = objects
                server.logs = logs
                server.endpoint = f"127.0.0.1:{server.server_port}"
                thread = Thread(target=server.serve_forever)
                thread.start()
                cleanup.callback(server.server_close)
                cleanup.callback(thread.join)
                cleanup.callback(server.shutdown)
                identity = root / role
                identity.mkdir()
                (identity / "web-identity.jwt").write_text(f"private-identity-{role}")
                origin = "http://" + server.endpoint
                endpoints[role] = Role(PublicClient(origin, origin, None), identity)

            report = preflight(endpoints, TraceWindows(logs), "objects")
        self.assertEqual(report["full_and_paginated_list_endpoints"], 2)
        self.assertEqual(len(report["phases"]), 8)
        for phase in report["phases"]:
            count = int(phase["mode"] == "gateway")
            self.assertEqual(sum(phase["owner_rpc_counts"].values()), count)
            self.assertEqual(phase["owner_rpc_counts"][phase["owner_role"]], count)
        self.assertNotIn("private-", json.dumps(report))

    def test_unexpected_owner_trace_cannot_pass_a_direct_phase(self):
        with TemporaryDirectory() as temporary:
            logs = {role: Path(temporary) / role for role in ROLES}
            for log in logs.values():
                log.touch()

            def direct():
                logs["left"].write_text("io_request class=s3 op=get\n"
                                        "io_request class=s3 op=other\n")

            with self.assertRaisesRegex(s3.Failure, "unexpected public or owner RPC trace"):
                TraceWindows(logs).measure("left", "left", "GET", direct)


if __name__ == "__main__":
    unittest.main()
