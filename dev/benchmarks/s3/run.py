#!/usr/bin/env python3
"""Bounded HTTP/1.1 S3 load client. Docker/VM lifecycle and server sampling are external."""
import argparse
import collections
import concurrent.futures
import datetime
import hashlib
import http.client
import importlib.util
import json
import math
import os
import pathlib
import resource
import random
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location('gamja_compose_e2e', ROOT / 'compose/tests/e2e.py')
helper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(helper)
MAX_SAMPLES = 100000
MAX_OBJECT = 1024 * 1024

class Failure(Exception):
    pass

def require(condition, message):
    if not condition:
        raise Failure(message)

def encode(value):
    return json.dumps(value, separators=(',', ':'), sort_keys=True)

def payload(seed, group, size):
    identity = ('gamja-load-v1:' + str(seed) + ':' + str(group)).encode()
    return hashlib.shake_256(identity).digest(size)

def digest(data):
    return hashlib.sha256(data).hexdigest()

def quantiles(samples):
    ordered = sorted(samples)
    def at(percent):
        return ordered[max(0, math.ceil(percent * len(ordered)) - 1)] if ordered else None
    return {'count': len(ordered), 'min_ns': ordered[0] if ordered else None, 'p50_ns': at(.5), 'p95_ns': at(.95), 'p99_ns': at(.99), 'max_ns': ordered[-1] if ordered else None}

class Credentials:
    def __init__(self, client, directory):
        self.client, self.directory = client, directory
        self.value, self.expiration, self.refreshes = None, 0, 0
    def get(self, lifetime):
        if self.value is not None and time.time() + lifetime + 60 < self.expiration:
            return self.value
        token_file = self.directory / 'web-identity.jwt'
        with token_file.open() as source:
            token = source.read(16385).strip()
        require(len(token) <= 16384, 'JWT fixture exceeds bound')
        body = urllib.parse.urlencode({'Action': 'AssumeRoleWithWebIdentity', 'Version': '2011-06-15', 'RoleArn': helper.ROLE, 'RoleSessionName': 's3-load-client', 'WebIdentityToken': token, 'DurationSeconds': '900'}).encode()
        data, _ = self.client.request('auth_url', 'POST', '/sts', body, {'Content-Type': 'application/x-www-form-urlencoded'})
        document = ET.fromstring(data)
        def text(name):
            element = document.find('.//{*}' + name)
            require(element is not None and element.text is not None, 'STS response missing required field')
            return element.text
        self.value = {'access_key': text('AccessKeyId'), 'secret_key': text('SecretAccessKey'), 'session_token': text('SessionToken')}
        self.expiration = datetime.datetime.fromisoformat(text('Expiration').replace('Z', '+00:00')).timestamp()
        require(self.expiration > time.time() + lifetime + 30, 'JWT/STS credential expires before cell can finish')
        self.refreshes += 1
        return self.value

class Persistent:
    def __init__(self, client, timeout):
        self.client, self.timeout, self.connection = client, timeout, None
        self.reconnections, self.connect_ns = 0, 0
    def connect(self):
        if self.connection is None:
            start = time.perf_counter_ns()
            connection = self.client.connection('s3_url')
            connection.timeout = self.timeout
            connection.connect()
            self.connection = connection
            self.reconnections += 1
            self.connect_ns += time.perf_counter_ns() - start
    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None
    def call(self, method, path, body, headers, bound, *, timing=None, body_pause_ms=0):
        connection = self.connection
        connection.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        for name, value in headers.items():
            connection.putheader(name, value)
        connection.putheader('Content-Length', str(len(body)))
        if body_pause_ms:
            split = min(64 * 1024, len(body) // 2)
            data = memoryview(body)
            connection.endheaders(data[:split])
            paused = time.monotonic_ns()
            time.sleep(body_pause_ms / 1000)
            resumed = time.monotonic_ns()
            if timing is not None:
                timing["body_pause_start_ns"] = paused
                timing["body_pause_end_ns"] = resumed
            connection.send(data[split:])
        else:
            connection.endheaders(body)
        if timing is not None:
            timing["body_sent_monotonic_ns"] = time.monotonic_ns()
        response = connection.getresponse()
        if timing is not None:
            timing["response_headers_monotonic_ns"] = time.monotonic_ns()
        data = response.read(bound + 1)
        if len(data) > bound:
            raise Failure('response exceeds requested bound')
        status = response.status
        fields = {key.lower(): value for key, value in response.getheaders()}
        if response.will_close:
            self.close()
        return status, data, fields

def signed(client, credentials, method, path, body=b'', extras=None):
    # All SHA256/HMAC and payload preparation occurs before API timing begins.
    return client.signed_headers(credentials, method, path, body, extras)

def setup_call(connection, client, credentials, method, path, body=b'', extras=None):
    headers = signed(client, credentials, method, path, body, extras)
    connection.connect()
    return connection.call(method, path, body, headers, max(len(body), MAX_OBJECT, 16384))

def setup_status(status, expected, method, data, label):
    if status != expected:
        # The shared formatter only emits numeric status and allowlisted error code.
        raise Failure(label + ': ' + str(helper.status_failure(method, status, data)))

def corpus_preflight(args, client, credentials):
    connection = Persistent(client, args.timeout_seconds)
    count = args.corpus_bytes // args.corpus_object_bytes
    report = {'ok': False, 'expected_objects': count, 'checked_objects': 0, 'head_attempts': 0, 'confirmed_logical_bytes': 0, 'metadata_preconditioned': True, 'outside_measured_intervals': True, 'full_corpus_content_downloaded': False, 'http_status_counts': {}}
    started = time.monotonic()
    try:
        for index in range(count):
            body = payload(args.seed, 'corpus-' + str(index), args.corpus_object_bytes)
            sha = digest(body)
            path = '/' + args.bucket + '/' + args.prefix + '/corpus/' + str(index)
            report['head_attempts'] += 1
            status, data, fields = setup_call(connection, client, credentials.get(args.timeout_seconds), 'HEAD', path)
            statuses=report['http_status_counts']
            statuses[str(status)]=statuses.get(str(status),0)+1
            setup_status(status, 200, 'HEAD', data, 'corpus preflight failed')
            require(int(fields.get('content-length', '-1')) == args.corpus_object_bytes and fields.get('x-amz-meta-bench-sha256') == sha, 'corpus preflight length/hash metadata mismatch')
            report['checked_objects'] += 1
            report['confirmed_logical_bytes'] += args.corpus_object_bytes
        report['ok'] = True
        return report
    finally:
        connection.close()
        report['wall_seconds'] = time.monotonic() - started
        report['head_errors'] = report['head_attempts'] - report['checked_objects']
        (args.output_dir / 'preflight.json').write_text(encode(report) + '\n')

def corpus(args, client, credentials):
    connection = Persistent(client, args.timeout_seconds)
    count = math.ceil(args.corpus_bytes / args.corpus_object_bytes)
    logical, created, reused = 0, 0, 0
    started = time.monotonic()
    try:
        for index in range(count):
            size = min(args.corpus_object_bytes, args.corpus_bytes - index * args.corpus_object_bytes)
            body = payload(args.seed, 'corpus-' + str(index), size)
            sha = digest(body)
            path = '/' + args.bucket + '/' + args.prefix + '/corpus/' + str(index)
            status, data, fields = setup_call(connection, client, credentials.get(args.timeout_seconds), 'HEAD', path)
            if status == 200:
                require(int(fields.get('content-length', '-1')) == size and fields.get('x-amz-meta-bench-sha256') == sha, 'existing corpus differs; use a new prefix')
                reused += 1
            else:
                setup_status(status, 404, 'HEAD', data, 'corpus setup HEAD failed')
                status, data, _ = setup_call(connection, client, credentials.get(args.timeout_seconds), 'PUT', path, body, {'x-amz-meta-bench-sha256': sha})
                setup_status(status, 200, 'PUT', data, 'corpus setup PUT failed')
                created += 1
            logical += size
    finally:
        connection.close()
    return {'phase': 'preload', 'confirmed_corpus_objects': count, 'confirmed_corpus_logical_bytes': logical, 'new_objects': created, 'reused_objects': reused, 'generated_corpus': 'deterministic unique SHAKE256 streams; no compression/dedup expectation is asserted', 'server_unique_chunk_bytes': None, 'wall_seconds': time.monotonic() - started}

def hotset(args, client, credentials, size):
    result = []
    connection = Persistent(client, args.timeout_seconds)
    try:
        for index in range(args.hotset_objects):
            group = 'duplicate-' + str(size) if args.pattern == 'duplicate' else 'hotset-' + str(size) + '-' + str(index)
            body = payload(args.seed, group, size)
            sha = digest(body)
            key = args.prefix + '/read/' + args.pattern + '/' + str(size) + '/' + str(index)
            path = '/' + args.bucket + '/' + key
            status, data, fields = setup_call(connection, client, credentials.get(args.timeout_seconds), 'HEAD', path)
            if status == 200:
                require(int(fields.get('content-length', '-1')) == size and fields.get('x-amz-meta-bench-sha256') == sha, 'existing hotset differs; use a new prefix')
            else:
                setup_status(status, 404, 'HEAD', data, 'hotset setup HEAD failed')
                status, data, _ = setup_call(connection, client, credentials.get(args.timeout_seconds), 'PUT', path, body, {'x-amz-meta-bench-sha256': sha})
                setup_status(status, 200, 'PUT', data, 'hotset setup PUT failed')
            result.append({'key': key, 'sha256': sha})
    finally:
        connection.close()
    return result

class Cell:
    def __init__(self, args, client, credential, size, concurrency, phase, readset, case_id, raw):
        self.args, self.client, self.credential = args, client, credential
        self.size, self.concurrency, self.phase = size, concurrency, phase
        self.readset, self.case_id, self.raw = readset, case_id, raw
        self.lock = threading.Lock()
        self.barrier = threading.Barrier(concurrency + 1, action=self.begin)
        self.count, self.successful, self.samples = 0, 0, []
        self.success_samples = []
        self.statuses, self.errors = collections.Counter(), collections.Counter()
        self.prep_ns, self.verify_ns, self.bytes, self.written = 0, 0, 0, 0
        self.connect_ns, self.connections, self.setup_errors = 0, 0, []
        self.started, self.started_unix_ns = None, None
    def begin(self):
        self.started, self.started_unix_ns = time.monotonic(), time.time_ns()
        self.cpu_started = time.process_time()
        self.usage_started = resource.getrusage(resource.RUSAGE_SELF)
    def claim(self):
        with self.lock:
            elapsed = time.monotonic() - self.started
            if elapsed >= self.args.max_seconds or self.count >= MAX_SAMPLES or (elapsed >= self.args.min_seconds and self.count >= self.args.operations):
                return None
            number = self.count
            self.count += 1
            return number
    def worker(self, worker):
        connection = Persistent(self.client, self.args.timeout_seconds)
        try:
            try:
                connection.connect()
            except Exception as error:
                with self.lock:
                    self.setup_errors.append(type(error).__name__)
            self.barrier.wait()
            if connection.connection is None:
                return
            local = 0
            rng = random.Random(self.args.seed ^ (worker << 16) ^ self.size)
            while True:
                sequence = self.claim()
                if sequence is None:
                    break
                prepared = time.perf_counter_ns()
                expected, extras, body = None, None, b''
                if self.phase == 'put':
                    partition = self.args.hotset_objects // self.concurrency
                    slot = worker * partition + local % partition
                    key = self.args.prefix + '/write/' + self.args.pattern + '/' + str(self.size) + '/' + str(slot)
                    group = 'duplicate-' + str(self.size) if self.args.pattern == 'duplicate' else 'write-' + str(self.args.write_generation) + '-' + str(self.size) + '-' + str(self.concurrency) + '-' + str(sequence)
                    body = payload(self.args.seed, group, self.size)
                    method, length = 'PUT', self.size
                elif self.phase == 'range':
                    index = rng.randrange(self.args.corpus_bytes // self.args.corpus_object_bytes)
                    length = self.size
                    offset = rng.randrange(self.args.corpus_object_bytes - length + 1)
                    source = payload(self.args.seed, 'corpus-' + str(index), self.args.corpus_object_bytes)
                    expected = digest(source[offset:offset + length])
                    del source
                    key = self.args.prefix + '/corpus/' + str(index)
                    method = 'GET'
                    extras = {'Range': 'bytes=' + str(offset) + '-' + str(offset + length - 1)}
                else:
                    obj = self.readset[(worker + local * self.concurrency) % len(self.readset)]
                    key, method = obj['key'], 'GET'
                    expected, length = obj['sha256'], self.size
                path = '/' + self.args.bucket + '/' + key
                headers = signed(self.client, self.credential, method, path, body, extras)
                try:
                    connection.connect()
                except Exception as error:
                    with self.lock:
                        self.setup_errors.append(type(error).__name__)
                    break
                preparation_ns = time.perf_counter_ns() - prepared
                started = time.perf_counter_ns()
                status, error_type, data = 0, None, b''
                try:
                    status, data, _ = connection.call(method, path, body, headers, max(length, 16384))
                except Exception as error:
                    error_type = type(error).__name__
                    connection.close()
                latency = time.perf_counter_ns() - started
                verify_start = time.perf_counter_ns()
                expected_status = 206 if self.phase == 'range' else 200
                success = status == expected_status and error_type is None
                if success and expected is not None and (len(data) != length or digest(data) != expected):
                    success, error_type = False, 'VerificationMismatch'
                verification_ns = time.perf_counter_ns() - verify_start
                with self.lock:
                    self.samples.append(latency)
                    self.statuses[str(status)] += 1
                    if not success:
                        self.errors[error_type or 'HTTP' + str(status)] += 1
                    else:
                        self.successful += 1
                        self.success_samples.append(latency)
                        self.bytes += length
                        if self.phase == 'put':
                            self.written += length
                    self.prep_ns += preparation_ns
                    self.verify_ns += verification_ns
                    self.raw.write(encode({'case_id': self.case_id, 'sequence': sequence, 'worker': worker, 'latency_ns': latency, 'preparation_ns': preparation_ns, 'verification_ns': verification_ns, 'status': status, 'error_type': error_type, 'success': success, 'payload_bytes': length}) + '\n')
                local += 1
        finally:
            connection.close()
            with self.lock:
                self.connect_ns += connection.connect_ns
                self.connections += connection.reconnections
    def run(self):
        with concurrent.futures.ThreadPoolExecutor(max_workers=self.concurrency) as pool:
            futures = [pool.submit(self.worker, worker) for worker in range(self.concurrency)]
            self.barrier.wait()
            for future in futures:
                future.result()
        elapsed = time.monotonic() - self.started
        after = resource.getrusage(resource.RUSAGE_SELF)
        process_cpu = time.process_time() - self.cpu_started
        before = self.usage_started
        attempts = len(self.samples)
        return {'case_id': self.case_id, 'phase': self.phase, 'object_bytes': self.size, 'range_bytes': self.size if self.phase == 'range' else None, 'read_working_set': 'uniform full background corpus' if self.phase == 'range' else ('bounded per-size hotset' if self.phase == 'get' else None), 'write_generation': self.args.write_generation, 'concurrency': self.concurrency, 'pattern': self.args.pattern, 'started_unix_ns': self.started_unix_ns, 'ended_unix_ns': time.time_ns(), 'elapsed_seconds': elapsed, 'attempted_api_ops': attempts, 'successful_api_ops': self.successful, 'errors': dict(self.errors), 'http_status_counts': dict(self.statuses), 'setup_errors': self.setup_errors, 'api_ops_per_second': attempts / elapsed, 'successful_ops_per_second': self.successful / elapsed, 'successful_payload_bytes_per_second': self.bytes / elapsed, 'successful_put_logical_bytes': self.written, 'attempted_put_logical_bytes': attempts * self.size if self.phase == 'put' else 0, 'server_current_logical_bytes': None, 'server_unique_chunk_bytes': None, 'unique_input_logical_bytes': self.written if self.args.pattern == 'unique' else None, 'current_write_hotset_logical_ceiling': self.args.hotset_objects * self.size if self.phase == 'put' else 0, 'latency_all_attempts': quantiles(self.samples), 'latency_successful_only': quantiles(self.success_samples), 'small_sample': attempts < 1000, 'min_duration_met': elapsed >= self.args.min_seconds, 'desired_samples_met': attempts >= self.args.operations, 'sample_cap_reached': attempts >= MAX_SAMPLES, 'admission_max_seconds': self.args.max_seconds, 'inflight_can_finish_after_admission_deadline': True, 'preparation_total_ns': self.prep_ns, 'verification_total_ns': self.verify_ns, 'connect_total_ns': self.connect_ns, 'connection_count': self.connections, 'client_cpu_seconds': process_cpu, 'client_cpu_one_core_percent': process_cpu / elapsed * 100, 'client_user_cpu_seconds': after.ru_utime - before.ru_utime, 'client_system_cpu_seconds': after.ru_stime - before.ru_stime}

BENCH_PREFIX = 'GAMJA_BENCH_S3_'
BENCH_DEFAULTS = {
    'prefix': ('PREFIX', 's3-load-v1', str),
    'bucket': ('BUCKET', 'objects', str),
    'seed': ('SEED', 1, int),
    'write_generation': ('WRITE_GENERATION', None, int),
    'corpus_bytes': ('CORPUS_BYTES', 128 * 1024 * 1024, int),
    'corpus_object_bytes': ('CORPUS_OBJECT_BYTES', MAX_OBJECT, int),
    'sizes': ('SIZES', '4096,65536,1048576', str),
    'concurrency': ('CONCURRENCY', '1,4,16', str),
    'phases': ('PHASES', 'put,get,range', str),
    'pattern': ('PATTERN', 'unique', str),
    'hotset_objects': ('HOTSET_OBJECTS', 64, int),
    'operations': ('SAMPLES', 1000, int),
    'min_seconds': ('MIN_SECONDS', 8, float),
    'max_seconds': ('MAX_SECONDS', 30, float),
    'timeout_seconds': ('TIMEOUT_SECONDS', 10, float),
}

def apply_environment(args, environment):
    known = {BENCH_PREFIX + entry[0] for entry in BENCH_DEFAULTS.values()}
    if any(name.startswith(BENCH_PREFIX) and name not in known for name in environment):
        raise Failure('unknown S3 benchmark environment field')
    for field, (name, default, convert) in BENCH_DEFAULTS.items():
        if getattr(args, field, None) is not None:
            continue  # Explicit CLI wins, including over an invalid unused env value.
        value = environment.get(BENCH_PREFIX + name, default)
        if field == 'write_generation' and value is None:
            value = time.time_ns()
        try:
            if isinstance(value, str):
                if len(value.encode('utf-8')) > 4096:
                    raise ValueError()
            value = convert(value)
        except (ValueError, TypeError, UnicodeError, OverflowError):
            raise Failure('invalid S3 benchmark environment value') from None
        setattr(args, field, value)
    return args

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['preload', 'matrix'])
    parser.add_argument('--fixtures-dir', required=True, type=pathlib.Path)
    parser.add_argument('--ca-file', required=True, type=pathlib.Path)
    parser.add_argument('--output-dir', required=True, type=pathlib.Path)
    parser.add_argument('--prefix')
    parser.add_argument('--bucket')
    parser.add_argument('--seed', type=int)
    parser.add_argument('--write-generation', type=int, help='reported deterministic stream generation; use a fresh generation for each unique-write comparison')
    parser.add_argument('--corpus-bytes', type=int)
    parser.add_argument('--corpus-object-bytes', type=int)
    parser.add_argument('--sizes')
    parser.add_argument('--concurrency')
    parser.add_argument('--phases')
    parser.add_argument('--pattern', choices=['unique', 'duplicate'])
    parser.add_argument('--hotset-objects', type=int)
    parser.add_argument('--operations', '--samples', dest='operations', type=int)
    parser.add_argument('--min-seconds', type=float)
    parser.add_argument('--max-seconds', type=float)
    parser.add_argument('--timeout-seconds', type=float)
    args = parser.parse_args()
    try:
        apply_environment(args, os.environ)
        require(args.pattern in ['unique', 'duplicate'], 'invalid benchmark pattern')
        require(0 <= args.seed < 2 ** 64, 'seed must be uint64')
        sizes = [int(value) for value in args.sizes.split(',')]
        concurrencies = [int(value) for value in args.concurrency.split(',')]
        phases = args.phases.split(',')
        require(1 <= len(sizes) <= 4 and all(1 <= size <= MAX_OBJECT for size in sizes), 'sizes outside bounded 1byte..1MiB range')
        require(1 <= len(concurrencies) <= 8 and all(1 <= value <= 16 and args.hotset_objects % value == 0 for value in concurrencies), 'concurrency must divide hotset and be1..16')
        require(1 <= args.hotset_objects <= 256, 'invalid hotset bound')
        require(0 < args.min_seconds <= args.max_seconds <= 60 and 1 <= args.operations <= MAX_SAMPLES and 0 < args.timeout_seconds <= 30, 'invalid sample/time bounds')
        require(0 < args.corpus_bytes <= 4 * 1024 ** 3 and 1 <= args.corpus_object_bytes <= MAX_OBJECT and args.corpus_bytes % args.corpus_object_bytes == 0 and math.ceil(args.corpus_bytes / args.corpus_object_bytes) <= 4096 and max(sizes) <= args.corpus_object_bytes, 'invalid corpus/range bounds')
        require(0 <= args.write_generation < 2 ** 64, 'write generation must be uint64')
        require(len(phases) <= 3 and all(phase in ['put', 'get', 'range'] for phase in phases), 'invalid matrix phases')
        require(args.prefix and all(char.isalnum() or char in '/-_' for char in args.prefix) and all(char.isascii() for char in args.prefix) and len(args.prefix) <= 128, 'invalid benchmark prefix')
        require(args.bucket == 'objects', 'fixture mapping grants objects bucket only')
        args.output_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
        settings = {key: str(value) if isinstance(value, pathlib.Path) else value for key, value in vars(args).items()}
        (args.output_dir / 'settings.json').write_text(encode(settings) + '\n')
        client = helper.Client(args.fixtures_dir, args.ca_file)
        credentials = Credentials(client, args.fixtures_dir)
        credentials.get(args.max_seconds + args.timeout_seconds)
        if args.phase == 'preload':
            report = corpus(args, client, credentials)
            report['ok'] = True
            (args.output_dir / 'result.json').write_text(encode(report) + '\n')
            print(encode(report))
            return 0
        preflight = corpus_preflight(args, client, credentials)
        rows = []
        with (args.output_dir / 'latencies.jsonl').open('x') as raw, (args.output_dir / 'events.jsonl').open('x') as events:
            for size in sizes:
                readset = hotset(args, client, credentials, size)
                for concurrency in concurrencies:
                    for phase in phases:
                        case_id = str(size) + '-' + str(concurrency) + '-' + phase + '-' + str(time.time_ns())
                        credential = credentials.get(args.max_seconds + args.timeout_seconds)
                        events.write(encode({'event': 'start', 'case_id': case_id, 'unix_ns': time.time_ns(), 'size': size, 'concurrency': concurrency, 'phase': phase}) + '\n')
                        events.flush()
                        cell = Cell(args, client, credential, size, concurrency, phase, readset, case_id, raw)
                        row = cell.run()
                        row['corpus_requested_logical_bytes'] = args.corpus_bytes
                        row['corpus_preflight_checked_objects'] = preflight['checked_objects']
                        row['corpus_preflight_head_attempts'] = preflight['head_attempts']
                        row['corpus_metadata_preconditioned_outside_timing'] = True
                        row['read_hotset_objects'] = args.hotset_objects
                        row['read_hotset_logical_bytes'] = args.hotset_objects * size
                        rows.append(row)
                        raw.flush()
                        events.write(encode({'event': 'end', 'case_id': case_id, 'unix_ns': time.time_ns()}) + '\n')
                        events.flush()
                        print(encode(row), flush=True)
        report = {'ok': True, 'format_version': 1, 'corpus_preflight': preflight, 'client': 'stdlib Python verified TLS persistent HTTP/1.1', 'load_model': 'closed-loop; preparation and verification outside API timer but inside wallthroughput and processCPU', 'quantile_method': 'exact nearest rank ceil(p*n), all attempted HTTP operations including failures', 'credential_refreshes': credentials.refreshes, 'server_unique_chunk_bytes': None, 'rows': rows, 'limitations': ['No server IOPS inferred from client API operations.', 'No server memory conclusion from clientRSS; join external sampler by timestamps.', 'Errors/statuses remain in latency populations; no automatic request retries.', '30s bounds admission; already-started calls may finish up to request timeout later.', 'Bounded payload/read buffers<=1MiB each perworker plus TLS/library transient copies and capped100k latency samples; full corpus never retained in RAM.', 'No GC; unique PUTs leave historical bodies, so operator must budget capacity and phase counts.']}
        (args.output_dir / 'result.json').write_text(encode(report) + '\n')
        return 0 if all(not row['errors'] and not row['setup_errors'] for row in rows) else 1
    except Exception as error:
        print(encode({'ok': False, 'phase': args.phase, 'error': str(error) if isinstance(error, Failure) else type(error).__name__}), flush=True)
        return 1

if __name__ == '__main__':
    raise SystemExit(main())
