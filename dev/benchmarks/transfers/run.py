#!/usr/bin/env python3
"""Bounded HTTPS transfer/cancellation probe; never manages services, containers, or VMs."""
import argparse
import base64
import concurrent.futures
import datetime
import hashlib
import hmac
import http.client
import json
import os
import pathlib
import re
import socket
import ssl
import threading
import time
import urllib.parse
from dataclasses import dataclass

GENERATOR_BLOCK = 65536
EMPTY_SHA = hashlib.sha256(b'').hexdigest()

class Failure(Exception):
    pass

def require(condition, message):
    if not condition:
        raise Failure(message)

def bounded_file(path, limit):
    with path.open('rb') as source:
        data = source.read(limit + 1)
    require(len(data) <= limit, 'credential file exceeds bound')
    return data

@dataclass(frozen=True)
class Fixture:
    path: pathlib.Path
    size: int
    sha256: str

def generate(path, size, seed):
    """Fixed generator blocks make fixture identity independent of client/server buffer policy."""
    digest = hashlib.sha256()
    with path.open('xb') as output:
        for index, offset in enumerate(range(0, size, GENERATOR_BLOCK)):
            identity = b'gamja-transfer-v1\0' + seed.to_bytes(8, 'big') + index.to_bytes(8, 'big')
            block = hashlib.shake_256(identity).digest(min(GENERATOR_BLOCK, size - offset))
            output.write(block)
            digest.update(block)
    return Fixture(path, size, digest.hexdigest())

def range_digest(fixture, offset, length):
    with fixture.path.open('rb') as source:
        source.seek(offset)
        data = source.read(length)
    require(len(data) == length, 'fixture range is truncated')
    return hashlib.sha256(data).hexdigest()

def signed_headers(credentials, host, method, target, payload_sha, extras=None):
    now = datetime.datetime.now(datetime.timezone.utc)
    stamp = now.strftime('%Y%m%dT%H%M%SZ')
    headers = {'host': host, 'x-amz-date': stamp, 'x-amz-content-sha256': payload_sha,
               'x-amz-security-token': credentials['session_token']}
    headers.update({key.lower(): value for key, value in (extras or {}).items()})
    parsed = urllib.parse.urlsplit(target)
    query = '&'.join(urllib.parse.quote(key, safe='-_.~') + '=' + urllib.parse.quote(value, safe='-_.~')
                     for key, value in sorted(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)))
    names = ';'.join(sorted(headers))
    fields = ''.join(key + ':' + ' '.join(headers[key].strip().split()) + '\n' for key in sorted(headers))
    canonical = '\n'.join([method, parsed.path, query, fields, names, payload_sha])
    scope = stamp[:8] + '/us-east-1/s3/aws4_request'
    message = 'AWS4-HMAC-SHA256\n' + stamp + '\n' + scope + '\n' + hashlib.sha256(canonical.encode()).hexdigest()
    key = ('AWS4' + credentials['secret_key']).encode()
    for component in [stamp[:8], 'us-east-1', 's3', 'aws4_request']:
        key = hmac.new(key, component.encode(), hashlib.sha256).digest()
    signature = hmac.new(key, message.encode(), hashlib.sha256).hexdigest()
    headers['authorization'] = ('AWS4-HMAC-SHA256 Credential=' + credentials['access_key'] + '/' + scope
                                + ', SignedHeaders=' + names + ', Signature=' + signature)
    return headers

def force_close(connection, response=None):
    try:
        if connection.sock is not None:
            connection.sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    if response is not None:
        response.close()
    connection.close()

class Recorder:
    def __init__(self, directory):
        self.directory, self.lock = directory, threading.Lock()
        self.raw = (directory / 'raw.jsonl').open('x')
        self.rows, self.windows = [], []
    def measure(self, protocol, operation, worker, action):
        row = {'protocol': protocol, 'operation': operation, 'worker': worker,
               'start_unix_ns': time.time_ns()}
        started = time.monotonic_ns()
        try:
            result, details = action()
            row.update(details)
            row['ok'] = True
            return result
        except Exception as error:
            row['ok'] = False
            row['error'] = str(error) if isinstance(error, Failure) else type(error).__name__
            if getattr(error, 'http_status', None) is not None:
                row['status'] = error.http_status
            raise
        finally:
            row['end_unix_ns'] = time.time_ns()
            row['wall_ns'] = time.monotonic_ns() - started
            with self.lock:
                self.rows.append(row)
                self.raw.write(json.dumps(row, sort_keys=True) + '\n')
                self.raw.flush()
    def phase(self, name, actions):
        window = {'name': name, 'start_unix_ns': time.time_ns()}
        try:
            errors = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(actions)) as executor:
                futures = [executor.submit(action) for action in actions]
                for future in futures:
                    try:
                        future.result()
                    except Exception as error:
                        errors.append(error)
            if errors:
                raise errors[0]
        finally:
            window['end_unix_ns'] = time.time_ns()
            self.windows.append(window)
    def finish(self, settings, fixtures, error=None):
        report = {'ok': error is None, 'settings': settings, 'fixtures': [
            {'name': fixture.path.name, 'bytes': fixture.size, 'sha256': fixture.sha256} for fixture in fixtures],
            'windows': self.windows, 'attempts': len(self.rows),
            'failed_attempts': sum(not row['ok'] for row in self.rows),
            'scope': 'closed-loop functional transfer/cancellation probe; too few samples for p99/SLO claims',
            'server_memory_and_block_io': 'external observer required; client output is not server RSS'}
        if error is not None:
            report['error'] = str(error) if isinstance(error, Failure) else type(error).__name__
        self.raw.close()
        (self.directory / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
        return report

class Endpoint:
    def __init__(self, name, url, context, buffer_bytes, timeout, recorder, credentials=None, basic=None):
        self.origin = urllib.parse.urlsplit(url)
        require(self.origin.scheme == 'https' and self.origin.hostname and self.origin.username is None
                and self.origin.password is None
                and self.origin.path in ('', '/') and not self.origin.query and not self.origin.fragment,
                'clean CA-verified HTTPS endpoints required')
        self.name, self.context, self.buffer_bytes, self.timeout, self.recorder = name, context, buffer_bytes, timeout, recorder
        self.credentials, self.basic = credentials, basic
    def target(self, value):
        parsed = urllib.parse.urlsplit(urllib.parse.urljoin(self.origin.geturl(), value))
        require(parsed.scheme == self.origin.scheme and parsed.netloc == self.origin.netloc
                and not parsed.fragment and not any(character in value for character in '\r\n'),
                'off-origin or invalid upload location rejected')
        return urllib.parse.urlunsplit(('', '', parsed.path, parsed.query, ''))
    def headers(self, method, target, payload_sha=EMPTY_SHA, extras=None):
        if self.credentials:
            fields = signed_headers(self.credentials, self.origin.netloc, method, target, payload_sha, extras)
        else:
            fields = {'host': self.origin.netloc, 'authorization': self.basic}
            fields.update({key.lower(): value for key, value in (extras or {}).items()})
        fields['accept-encoding'] = 'identity'
        return fields
    def connect(self, method, target, fields, length, small_receive=False):
        connection = http.client.HTTPSConnection(self.origin.hostname, self.origin.port or 443,
            context=self.context, timeout=self.timeout, blocksize=self.buffer_bytes)
        try:
            connection.connect()
            if small_receive:
                connection.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16384)
            connection.putrequest(method, target, skip_host=True, skip_accept_encoding=True)
            for name, value in fields.items():
                connection.putheader(name, value)
            connection.putheader('Content-Length', str(length))
            connection.endheaders()
            return connection
        except Exception:
            connection.close()
            raise
    def send_file(self, connection, source, limit):
        sent = 0
        while sent < limit:
            block = source.read(min(self.buffer_bytes, limit - sent))
            require(bool(block), 'source fixture is truncated')
            connection.send(block)
            sent += len(block)
        return sent
    def request(self, operation, worker, method, target, expected, fixture=None, extras=None,
                expected_bytes=None, expected_sha=None, expected_content_range=None):
        target = self.target(target)
        fields = self.headers(method, target, fixture.sha256 if fixture else EMPTY_SHA, extras)
        # Payload generation and upload SHA256 are already complete before this timer.
        def action():
            connection = response = None
            try:
                connection = self.connect(method, target, fields, fixture.size if fixture else 0)
                if fixture:
                    with fixture.path.open('rb') as source:
                        self.send_file(connection, source, fixture.size)
                response = connection.getresponse()
                status = response.status
                require(status == expected, 'unexpected HTTP status=' + str(status))
                result = {key.lower(): value for key, value in response.getheaders()}
                if expected_content_range is not None:
                    require(result.get('content-range') == expected_content_range,
                            'response Content-Range differs')
                digest, received = hashlib.sha256(), 0
                while True:
                    block = response.read(self.buffer_bytes)
                    if not block:
                        break
                    received += len(block)
                    require(received <= (expected_bytes if expected_bytes is not None else 65536),
                            'response exceeds expected test bound')
                    digest.update(block)
                if expected_bytes is not None:
                    require(received == expected_bytes, 'response byte length differs')
                if expected_sha is not None:
                    require(digest.hexdigest() == expected_sha, 'response SHA256 differs')
                return result, {'status': status, 'sent_bytes': fixture.size if fixture else 0,
                                'received_bytes': received, 'sha256_verified': expected_sha is not None}
            except Exception as error:
                if response is not None:
                    error.http_status = response.status
                raise
            finally:
                if connection:
                    force_close(connection, response)
        return self.recorder.measure(self.name, operation, worker, action)
    def abort_upload(self, worker, method, target, fixture):
        target = self.target(target)
        fields = self.headers(method, target, fixture.sha256, {'content-type': 'application/octet-stream'})
        def action():
            connection = self.connect(method, target, fields, fixture.size)
            try:
                with fixture.path.open('rb') as source:
                    sent = self.send_file(connection, source, 128 * 1024)
                time.sleep(.1)
                return None, {'cancelled': True, 'client_sent_prefix_bytes': sent,
                              'declared_bytes': fixture.size, 'backend_acceptance_proven': False}
            finally:
                force_close(connection)
        self.recorder.measure(self.name, 'partial-upload-cancel', worker, action)
    def slow_cancel(self, worker, target, ready, pause):
        target = self.target(target)
        fields = self.headers('GET', target)
        def action():
            connection = response = None
            try:
                connection = self.connect('GET', target, fields, 0, small_receive=True)
                response = connection.getresponse()
                require(response.status == 200, 'slow GET unexpected HTTP status=' + str(response.status))
                require(response.read(1) != b'', 'slow GET returned empty content')
                ready.set()
                time.sleep(pause)
                return None, {'status': response.status, 'received_bytes': 1, 'cancelled': True,
                              'pause_seconds': pause, 'client_socket_receive_bytes_requested': 16384}
            finally:
                ready.set()
                if connection:
                    force_close(connection, response)
        self.recorder.measure(self.name, 'slow-download-cancel', worker, action)

def add_digest(location, sha):
    parsed = urllib.parse.urlsplit(location)
    query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    require(not any(name == 'digest' for name, _ in query), 'upload location already contains digest')
    return urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
        urllib.parse.urlencode(query + [('digest', 'sha256:' + sha)]), ''))

def probe(args, recorder, fixtures, s3, registry):
    paths = ['/' + args.bucket + '/' + args.namespace + '/' + str(index) for index in range(len(fixtures))]
    blobs = ['/v2/' + args.repository + '/blobs/sha256:' + fixture.sha256 for fixture in fixtures]
    recorder.phase('s3-put', [lambda index=index: s3.request('put', index, 'PUT', paths[index], 200, fixture=fixtures[index])
                             for index in range(len(fixtures))])
    recorder.phase('s3-get', [lambda index=index: s3.request('get-full', index, 'GET', paths[index], 200,
        expected_bytes=fixtures[index].size, expected_sha=fixtures[index].sha256) for index in range(len(fixtures))])
    def registry_upload(index, fixture):
        fields = registry.request('upload-start', index, 'POST', '/v2/' + args.repository + '/blobs/uploads/', 202)
        registry.request('put', index, 'PUT', add_digest(fields['location'], fixture.sha256), 201,
                         fixture=fixture, extras={'content-type': 'application/octet-stream'})
    recorder.phase('registry-put', [lambda index=index: registry_upload(index, fixtures[index]) for index in range(len(fixtures))])
    recorder.phase('registry-get', [lambda index=index: registry.request('get-full', index, 'GET', blobs[index], 200,
        expected_bytes=fixtures[index].size, expected_sha=fixtures[index].sha256) for index in range(len(fixtures))])
    if args.phase == 'basic':
        return
    fixture = fixtures[0]
    def get_range(endpoint, target, count, operation='get-range'):
        offset = min(12345, fixture.size - count)
        end = offset + count - 1
        checksum = range_digest(fixture, offset, count)
        endpoint.request(operation, 0, 'GET', target, 206,
            extras={'range': f'bytes={offset}-{end}'},
            expected_bytes=count, expected_sha=checksum,
            expected_content_range=f'bytes {offset}-{end}/{fixture.size}')
    for endpoint, target in [(s3, paths[0]), (registry, blobs[0])]:
        recorder.phase(endpoint.name + '-ranges', [lambda: [get_range(endpoint, target, count) for count in (4096, 1)]])
        def slow_probe():
            events = [threading.Event() for _ in fixtures]
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(fixtures)) as executor:
                futures = [executor.submit(endpoint.slow_cancel, index, target, event, args.pause_seconds)
                           for index, event in enumerate(events)]
                for event in events:
                    require(event.wait(args.timeout_seconds), 'slow GET headers timed out')
                for future in futures:
                    if future.done():
                        future.result()
                # With two storage workers this may queue until the slow bodies close.
                get_range(endpoint, target, 4096, 'range-during-slow-cancel')
                for future in futures:
                    future.result()
            get_range(endpoint, target, 4096, 'range-after-slow-cancel')
        recorder.phase(endpoint.name + '-slow-cancel', [slow_probe])
    empty = Fixture(args.new_output / 'empty.bin', 0, EMPTY_SHA)
    empty.path.touch(mode=0o600, exist_ok=False)
    def empty_probe():
        s3.request('put-empty', 0, 'PUT', '/' + args.bucket + '/' + args.namespace + '/empty', 200, fixture=empty)
        s3.request('get-empty', 0, 'GET', '/' + args.bucket + '/' + args.namespace + '/empty', 200,
                   expected_bytes=0, expected_sha=EMPTY_SHA)
        registry_upload(0, empty)
        registry.request('get-empty', 0, 'GET', '/v2/' + args.repository + '/blobs/sha256:' + EMPTY_SHA, 200,
                         expected_bytes=0, expected_sha=EMPTY_SHA)
    recorder.phase('empty-objects', [empty_probe])
    def aborted():
        path = '/' + args.bucket + '/' + args.namespace + '/aborted'
        s3.abort_upload(0, 'PUT', path, fixture)
        s3.request('head-after-upload-cancel', 0, 'HEAD', path, 404)
        fields = registry.request('upload-start-abort', 0, 'POST', '/v2/' + args.repository + '/blobs/uploads/', 202)
        location = fields['location']
        registry.abort_upload(0, 'PATCH', location, fixture)
        status = registry.request('status-after-upload-cancel', 0, 'GET', location, 204)
        require(status.get('range') == '0-0', 'cancelled PATCH changed acknowledged offset')
        registry.request('cancel-upload', 0, 'DELETE', location, 204)
    recorder.phase('partial-upload-cancel', [aborted])

def parser(environment=None):
    environment = os.environ if environment is None else environment
    result = argparse.ArgumentParser(description=__doc__)
    for name in ['s3-url', 'registry-url', 'username', 'repository']:
        result.add_argument('--' + name, required=True)
    for name in ['ca-file', 'credentials-file', 'jwt-file', 'new-output']:
        result.add_argument('--' + name, required=True, type=pathlib.Path)
    result.add_argument('--bucket', default='objects')
    result.add_argument('--namespace', default='transfers')
    result.add_argument('--phase', choices=('basic',), help='basic runs only concurrent full PUT/GET/hash for both protocols')
    for name, default in [('bytes', 64 << 20), ('concurrency', 2), ('seed', 17),
                          ('client-buffer-bytes', 65536), ('pause-seconds', 3), ('timeout-seconds', 120)]:
        variable = 'GAMJA_BENCH_TRANSFER_' + name.upper().replace('-', '_')
        value = environment.get(variable, str(default))
        result.add_argument('--' + name, type=int, default=value, help='default from ' + variable)
    return result

def main():
    args = parser().parse_args()
    require(256 << 10 <= args.bytes <= 256 << 20, 'bytes must be 256 KiB..256 MiB')
    require(1 <= args.concurrency <= 2, 'concurrency must be 1..2')
    require(0 <= args.seed <= (1 << 64) - 2, 'seed must fit bounded unsigned identity')
    require(4096 <= args.client_buffer_bytes <= 262144, 'client buffer must be 4 KiB..256 KiB')
    require(1 <= args.pause_seconds <= 10 and 5 <= args.timeout_seconds <= 300, 'invalid timeout/pause bounds')
    require(re.fullmatch('[a-z0-9][a-z0-9-]{0,62}', args.namespace), 'bounded namespace required')
    require(re.fullmatch('[a-z0-9][a-z0-9.-]{0,62}', args.bucket), 'bounded simple S3 bucket required')
    require(re.fullmatch('[a-z0-9]+(?:[._/-][a-z0-9]+)*', args.repository) and len(args.repository) <= 200,
            'bounded simple registry repository required')
    require(args.username and len(args.username) <= 128 and args.username.isascii() and ':' not in args.username
            and '\r' not in args.username and '\n' not in args.username, 'bounded colon-free registry alias required')
    credentials = json.loads(bounded_file(args.credentials_file, 32768))
    require(all(isinstance(credentials.get(key), str) and 0 < len(credentials[key]) <= 16384
                and '\r' not in credentials[key] and '\n' not in credentials[key]
                for key in ('access_key', 'secret_key', 'session_token')), 'invalid S3 credential file')
    token = bounded_file(args.jwt_file, 16384).decode('utf-8').removesuffix('\n').removesuffix('\r')
    require(token and '\r' not in token and '\n' not in token, 'bounded single-line JWT required')
    context = ssl.create_default_context(cafile=str(args.ca_file))
    os.umask(0o077)
    args.new_output.mkdir(mode=0o700, parents=False, exist_ok=False)
    recorder = Recorder(args.new_output)
    fixtures, error = [], None
    try:
        fixtures = [generate(args.new_output / ('payload-' + str(index) + '.bin'), args.bytes, args.seed + index)
                    for index in range(args.concurrency)]
        basic = 'Basic ' + base64.b64encode((args.username + ':' + token).encode()).decode()
        s3 = Endpoint('s3', args.s3_url, context, args.client_buffer_bytes, args.timeout_seconds, recorder, credentials=credentials)
        registry = Endpoint('registry', args.registry_url, context, args.client_buffer_bytes, args.timeout_seconds, recorder, basic=basic)
        probe(args, recorder, fixtures, s3, registry)
    except Exception as caught:
        error = caught
    settings = {key: getattr(args, key) for key in ('bytes', 'concurrency', 'seed', 'client_buffer_bytes', 'pause_seconds', 'timeout_seconds')}
    settings['generator'] = 'shake256-gamja-transfer-v1-fixed64KiB-blocks-distinct-seed-per-worker'
    settings['hashing'] = 'upload hash and range reference computed before API timing; download verification included in wall time'
    report = recorder.finish(settings, fixtures, error)
    print(json.dumps({'ok': report['ok'], 'attempts': report['attempts'], 'failed_attempts': report['failed_attempts'],
                      **({'error': report['error']} if error else {})}))
    return 0 if error is None else 1

if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        print(json.dumps({'ok': False, 'error': str(error) if isinstance(error, Failure) else type(error).__name__}))
        raise SystemExit(1)
