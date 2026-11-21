#!/usr/bin/env python3
"""Verify a disposable two-range S3 bucket through both hybrid public endpoints."""

import argparse
from collections import Counter
from contextlib import closing
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import time
from urllib.parse import urlencode, urlsplit
import xml.etree.ElementTree as ET

from run import s3


ROLES = ("left", "right")
KEYS = {"left": "alpha/preflight", "right": "zulu/preflight"}
SIZE = 1024 * 1024
MAX_TRACE_SLICE = 1024 * 1024


class PublicClient(s3.helper.Client):
    def __init__(self, s3_url, auth_url, ca_file):
        self.settings = {"s3_url": s3_url, "auth_url": auth_url}
        self.origins = {kind: urlsplit(value) for kind, value in self.settings.items()}
        for origin in self.origins.values():
            s3.require(origin.scheme in ("http", "https") and origin.hostname
                       and not (origin.username or origin.password or origin.path
                                or origin.query or origin.fragment),
                       "public endpoints must be HTTP(S) origins")
        self.context = ssl.create_default_context(cafile=ca_file)

    def connection(self, field):
        origin = self.origins[field]
        if origin.scheme == "https":
            return http.client.HTTPSConnection(origin.hostname, origin.port, timeout=10,
                                               context=self.context)
        return http.client.HTTPConnection(origin.hostname, origin.port, timeout=10)


class Role:
    def __init__(self, client, identity_directory):
        self.client = client
        self.credentials = s3.Credentials(client, identity_directory)

    def call(self, method, path, body=b"", headers=None, bound=SIZE):
        credentials = self.credentials.get(15)
        signed = self.client.signed_headers(credentials, method, path, body, headers)
        with closing(self.client.connection("s3_url")) as connection:
            connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
            for name, value in signed.items():
                connection.putheader(name, value)
            connection.putheader("Content-Length", str(len(body)))
            connection.endheaders(body)
            response = connection.getresponse()
            data = response.read(bound + 1)
            s3.require(len(data) <= bound, "fixture response exceeds byte bound")
            s3.setup_status(response.status, 200, method, data, "signed preflight")
            return data, {name.lower(): value for name, value in response.getheaders()}


class TraceWindows:
    def __init__(self, locations):
        self.locations = locations

    def checkpoint(self):
        state = {role: path.stat() for role, path in self.locations.items()}
        s3.require(len({(row.st_dev, row.st_ino) for row in state.values()}) == len(ROLES),
                   "each process requires a distinct trace log")
        return state

    def counts(self, checkpoint):
        counters = Counter()
        for role, path in self.locations.items():
            before = checkpoint[role]
            with path.open("rb") as log:
                current = os.fstat(log.fileno())
                s3.require((current.st_dev, current.st_ino) == (before.st_dev, before.st_ino)
                           and current.st_size >= before.st_size, "trace log changed during observation")
                log.seek(before.st_size)
                data = log.read(MAX_TRACE_SLICE + 1)
            s3.require(len(data) <= MAX_TRACE_SLICE, "too many trace events for an isolated phase")
            complete = data.rpartition(b"\n")[0]
            for line in complete.splitlines():
                if not line.startswith(b"io_request "):
                    continue
                fields = dict(field.split(b"=", 1) for field in line.split()[1:])
                if fields.get(b"class") == b"s3":
                    counters[role, fields.get(b"op")] += 1
        return counters

    def measure(self, caller, owner, method, call):
        expected = Counter({(caller, method.lower().encode()): 1})
        if caller != owner:
            expected[owner, b"other"] = 1
        before = self.checkpoint()
        response = call()
        deadline = time.monotonic() + 3
        stable_at = None
        while time.monotonic() < deadline:
            observed = self.counts(before)
            s3.require(all(count <= expected[key] for key, count in observed.items()),
                       "unexpected public or owner RPC trace in isolated phase")
            if observed == expected:
                now = time.monotonic()
                if stable_at is None:
                    stable_at = now
                elif now - stable_at >= 0.10:
                    return response, {role: observed[role, b"other"] for role in ROLES}
            time.sleep(0.02)
        raise s3.Failure("public or owner RPC trace did not arrive for the phase")


def list_page(role, bucket, maximum=None, continuation=None):
    query = {"list-type": "2"}
    if maximum is not None:
        query["max-keys"] = maximum
    if continuation is not None:
        query["continuation-token"] = continuation
    data, _ = role.call("GET", f"/{bucket}?{urlencode(query)}", bound=16384)
    document = ET.fromstring(data)
    keys = [item.findtext("{*}Key") for item in document.findall("{*}Contents")]
    truncated = document.findtext("{*}IsTruncated")
    token = document.findtext("{*}NextContinuationToken")
    s3.require(truncated in ("true", "false") and (truncated == "true") == bool(token)
               and (not token or len(token) <= 4096), "invalid fixture LIST continuation")
    return keys, token


def verify_body(reply, expected, mode):
    body, fields = reply
    s3.require(body == expected and fields.get("content-length") == str(len(expected))
               and fields.get("etag") == '"' + hashlib.md5(expected, usedforsecurity=False).hexdigest() + '"'
               and fields.get("x-amz-meta-bench-path") == mode,
               "fixture GET body, length, ETag, or write metadata differs")


def preflight(endpoints, traces, bucket):
    for endpoint in endpoints.values():
        s3.require(list_page(endpoint, bucket) == ([], None), "fixture bucket must be empty")
    phases = []
    for owner, key in KEYS.items():
        path = f"/{bucket}/{key}"
        payload = s3.payload("gamja-owner-preflight-v1", owner, SIZE)
        for caller in (owner, next(role for role in ROLES if role != owner)):
            mode = "direct" if caller == owner else "gateway"
            endpoint = endpoints[caller]
            for method in ("PUT", "GET"):
                response, counts = traces.measure(caller, owner, method, lambda: endpoint.call(
                    method, path, payload if method == "PUT" else b"",
                    {"x-amz-meta-bench-path": mode} if method == "PUT" else None))
                if method == "GET":
                    verify_body(response, payload, mode)
                phases.append({"method": method, "mode": mode, "endpoint_role": caller,
                               "owner_role": owner, "owner_rpc_counts": counts})
        verify_body(endpoints[owner].call("GET", path), payload, "gateway")

    expected = list(KEYS.values())
    for endpoint in endpoints.values():
        s3.require(list_page(endpoint, bucket) == (expected, None), "full LIST differs across owner ranges")
        first, token = list_page(endpoint, bucket, maximum=1)
        s3.require(first == expected[:1] and token, "first LIST page differs")
        s3.require(list_page(endpoint, bucket, maximum=1, continuation=token) == (expected[1:], None),
                   "second LIST page differs")
    return {"ok": True, "payload_bytes": SIZE, "full_and_paginated_list_endpoints": len(ROLES),
            "compared_unique_keys": len(KEYS), "phases": phases}


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "Use fresh disposable owners with the same bucket and split at 'm'. Enable "
        "GAMJA_IO_REQUEST_TRACE=1 on both, feed their complete logs to distinct append-only "
        "trace files, and keep other S3 traffic off during preflight. The report contains no credentials."))
    parser.add_argument("--bucket", default="objects")
    parser.add_argument("--ca-file", type=Path, help="CA for both public HTTPS endpoints")
    for role in ROLES:
        parser.add_argument(f"--{role}-s3", required=True)
        parser.add_argument(f"--{role}-auth", required=True)
        parser.add_argument(f"--{role}-identity-directory", required=True, type=Path)
        parser.add_argument(f"--{role}-trace", required=True, type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", args.bucket):
        parser.error("fixture bucket needs a bounded DNS-compatible name")
    try:
        endpoints = {role: Role(PublicClient(getattr(args, f"{role}_s3"),
                                            getattr(args, f"{role}_auth"), args.ca_file),
                                getattr(args, f"{role}_identity_directory")) for role in ROLES}
        s3.require(args.left_s3 != args.right_s3 and args.left_auth != args.right_auth,
                   "each hybrid role needs its own public S3 and STS origin")
        traces = TraceWindows({role: getattr(args, f"{role}_trace") for role in ROLES})
        print(json.dumps(preflight(endpoints, traces, args.bucket), indent=2))
    except s3.Failure as error:
        raise SystemExit(str(error)) from None
    except (OSError, ValueError, http.client.HTTPException, ET.ParseError):
        raise SystemExit("could not read the fixture, verify a response, or capture traces") from None


if __name__ == "__main__":
    main()
