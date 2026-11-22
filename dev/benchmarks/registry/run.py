#!/usr/bin/env python3
"""CA-verified OCI blob workload; lifecycle and server sampling belong to the coordinator."""
import argparse
import base64
import collections
import concurrent.futures
import hashlib
import http.client
import json
import math
import os
import pathlib
import random
import ssl
import threading
import time
import urllib.parse


class Failure(Exception):
    def __init__(self, status=0):
        self.status = status


def payload(seed, group, size):
    return hashlib.shake_256((str(seed) + ':' + group).encode()).digest(size)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def quantiles(values):
    values = sorted(values)
    return {'count': len(values), **{
        'p' + str(p) + '_ns': values[math.ceil(len(values) * p / 100) - 1] if values else None
        for p in [50, 95, 99]}, 'max_ns': max(values) if values else None}


class Client:
    def __init__(self, args):
        self.args = args
        self.origin = urllib.parse.urlsplit(args.url)
        if (self.origin.scheme != 'https' or not self.origin.hostname or self.origin.username
                or self.origin.password or self.origin.path not in ['', '/']
                or self.origin.query or self.origin.fragment):
            raise ValueError('clean HTTPS origin required')
        self.context = ssl.create_default_context(cafile=str(args.ca_file))
        token = args.jwt_file.read_text().strip()
        self.authorization = 'Basic ' + base64.b64encode((args.username + ':' + token).encode()).decode()
        self.connection = None
        self.pending = None
        self.http_counts = collections.Counter()

    def close(self):
        if self.connection:
            self.connection.close()
        self.connection = None

    def connect(self):
        if self.connection is None:
            self.connection = http.client.HTTPSConnection(self.origin.hostname, self.origin.port,
                context=self.context, timeout=self.args.timeout_seconds)
            try:
                self.connection.connect()
            except Exception:
                self.close()
                raise

    def call(self, method, target, expected, body=b'', extras=None):
        self.connect()
        headers = {'Authorization': self.authorization, 'Content-Length': str(len(body)),
                   'Accept-Encoding': 'identity', **(extras or {})}
        try:
            self.connection.request(method, target, body, headers)
            response = self.connection.getresponse()
            data = response.read(1048576 + 16385)
            fields = dict(response.getheaders())
            status = response.status
            self.http_counts[str(status)] += 1
            if len(data) > 1048576 + 16384 or status != expected:
                raise Failure(status)
            return data, {key.lower(): value for key, value in fields.items()}
        except Exception:
            self.close()
            raise

    def upload(self, data):
        _, headers = self.call('POST', '/v2/' + self.args.repository + '/blobs/uploads/', 202)
        target = urllib.parse.urlsplit(urllib.parse.urljoin(self.args.url, headers['location']))
        if (target.scheme != self.origin.scheme or target.netloc != self.origin.netloc
                or target.fragment or any(c in headers['location'] for c in '\r\n')):
            raise ValueError('upload location rejected')
        self.pending = urllib.parse.urlunsplit(('', '', target.path, target.query, ''))
        sha = digest(data)
        query = urllib.parse.urlencode({'digest': 'sha256:' + sha})
        path = self.pending + ('&' if target.query else '?') + query
        _, fields = self.call('PUT', path, 201, data, {'Content-Type': 'application/octet-stream'})
        if fields.get('docker-content-digest') != 'sha256:' + sha:
            raise ValueError('digest acknowledgement mismatch')
        self.pending = None
        return sha

    def cleanup(self):
        if self.pending:
            target, self.pending = self.pending, None
            self.call('DELETE', target, 204)


def cell(args, size, concurrency, phase, hotset, corpus, raw):
    lock = threading.Lock()
    latencies, successes = [], []
    errors, statuses, http_counts = collections.Counter(), collections.Counter(), collections.Counter()
    state = {'claimed': 0, 'cleanup_errors': 0, 'setup_errors': []}

    def begin():
        state.update(start=time.monotonic(), started_unix_ns=time.time_ns(), cpu=time.process_time())

    barrier = threading.Barrier(concurrency + 1, action=begin)
    case_id = f'{size}-{concurrency}-{phase}'

    def worker(index):
        client = None
        rng = random.Random(args.seed ^ (index << 16) ^ size)
        local = 0
        setup_error = None
        try:
            client = Client(args)
            client.connect()
            client.http_counts.clear()
        except Exception as error:
            setup_error = type(error).__name__
            with lock:
                state['setup_errors'].append(setup_error)
        barrier.wait()
        try:
            while setup_error is None:
                with lock:
                    elapsed = time.monotonic() - state['start']
                    if (elapsed >= args.max_seconds or state['claimed'] >= 100000
                            or (elapsed >= args.min_seconds and state['claimed'] >= args.samples)):
                        break
                    sequence = state['claimed']
                    state['claimed'] += 1
                body, expected, extra = b'', None, None
                if phase == 'put':
                    body = payload(args.seed, f'write-{args.generation}-{size}-{concurrency}-{sequence}', size)
                    target = None
                elif phase == 'get':
                    sha = hotset[(index + local * concurrency) % len(hotset)]
                    target, expected = '/v2/' + args.repository + '/blobs/sha256:' + sha, sha
                else:
                    number = rng.randrange(len(corpus))
                    offset = rng.randrange(args.corpus_object_bytes - size + 1)
                    source = payload(args.seed, 'corpus-' + str(number), args.corpus_object_bytes)
                    expected = digest(source[offset:offset + size])
                    target = '/v2/' + args.repository + '/blobs/sha256:' + corpus[number]
                    extra = {'Range': f'bytes={offset}-{offset + size - 1}'}
                started = time.perf_counter_ns()
                status, error, data = 0, None, b''
                try:
                    if phase == 'put':
                        client.upload(body)
                        status = 201
                    else:
                        status = 206 if phase == 'range' else 200
                        data, _ = client.call('GET', target, status, extras=extra)
                except Exception as failure:
                    status = failure.status if isinstance(failure, Failure) else 0
                    error = type(failure).__name__
                latency = time.perf_counter_ns() - started
                if error is None and expected and (len(data) != size or digest(data) != expected):
                    error = 'VerificationMismatch'
                with lock:
                    latencies.append(latency)
                    statuses[str(status)] += 1
                    if error:
                        errors[error + ':' + str(status)] += 1
                    else:
                        successes.append(latency)
                    raw.write(json.dumps({'case_id': case_id, 'worker': index, 'sequence': sequence,
                        'latency_ns': latency, 'status': status, 'success': error is None,
                        'error_type': error, 'payload_bytes': size}) + '\n')
                try:
                    client.cleanup()
                except Exception:
                    with lock:
                        state['cleanup_errors'] += 1
                local += 1
        finally:
            if client is not None:
                client.close()
                with lock:
                    http_counts.update(client.http_counts)

    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(worker, n) for n in range(concurrency)]
        barrier.wait()
        for future in futures:
            future.result()
    elapsed = time.monotonic() - state['start']
    return {'protocol': 'registry', 'case_id': case_id, 'phase': phase, 'object_bytes': size,
        'concurrency': concurrency, 'started_unix_ns': state['started_unix_ns'], 'ended_unix_ns': time.time_ns(),
        'elapsed_seconds': elapsed, 'attempted_api_ops': len(latencies), 'successful_api_ops': len(successes),
        'errors': dict(errors), 'http_status_counts': dict(statuses), 'individual_http_status_counts': dict(http_counts),
        'successful_ops_per_second': len(successes) / elapsed, 'api_ops_per_second': len(latencies) / elapsed,
        'latency_all_attempts': quantiles(latencies), 'latency_successful_only': quantiles(successes),
        'small_sample': len(latencies) < 1000, 'desired_samples_met': len(latencies) >= args.samples,
        'min_duration_met': elapsed >= args.min_seconds, 'cleanup_errors': state['cleanup_errors'],
        'setup_errors': state['setup_errors'],
        'client_cpu_one_core_percent': (time.process_time() - state['cpu']) / elapsed * 100,
        'corpus_requested_logical_bytes': args.corpus_bytes}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('phase', choices=['preload', 'matrix'])
    for name in ['url', 'repository', 'username']:
        parser.add_argument('--' + name, required=True)
    for name in ['jwt-file', 'ca-file', 'output-dir']:
        parser.add_argument('--' + name, required=True, type=pathlib.Path)
    for name, default in [('samples', 1000), ('seed', 20261114), ('generation', 1),
            ('corpus-bytes', 134217728), ('corpus-object-bytes', 1048576), ('hotset-objects', 64),
            ('min-seconds', 8), ('max-seconds', 60), ('timeout-seconds', 15)]:
        variable = 'GAMJA_BENCH_REGISTRY_' + name.upper().replace('-', '_')
        parser.add_argument('--' + name, type=int, default=os.environ.get(variable, default))
    for name, default in [('sizes', '4096,65536'), ('concurrency', '1,4,16'), ('phases', 'put,get,range')]:
        parser.add_argument('--' + name, default=os.environ.get('GAMJA_BENCH_REGISTRY_' + name.upper(), default))
    args = parser.parse_args()
    sizes, concurrency = [list(map(int, getattr(args, k).split(','))) for k in ['sizes', 'concurrency']]
    if (not sizes or any(n < 1 or n > 1048576 for n in sizes) or not concurrency
            or any(n < 1 or n > 16 for n in concurrency) or not 1 <= args.samples <= 100000
            or not 0 <= args.min_seconds <= args.max_seconds <= 120 or args.max_seconds == 0
            or not 1 <= args.timeout_seconds <= 120 or not 1 <= args.hotset_objects <= 256
            or not 1 <= args.corpus_bytes <= 2147483648 or not 1 <= args.corpus_object_bytes <= 1048576
            or args.corpus_bytes % args.corpus_object_bytes or max(sizes) > args.corpus_object_bytes
            or any(p not in ['put', 'get', 'range'] for p in args.phases.split(','))
            or not args.repository.startswith('test/') or any(c in args.repository for c in '?\r\n#')
            or any(c in args.username for c in ':\r\n')):
        raise ValueError('invalid bounded benchmark settings')
    args.output_dir.mkdir(parents=True, exist_ok=False)
    client = Client(args)
    corpus = []
    # A duplicate upload preflight confirms every corpus digest before timed range requests.
    for n in range(args.corpus_bytes // args.corpus_object_bytes):
        body = payload(args.seed, 'corpus-' + str(n), args.corpus_object_bytes)
        sha = digest(body)
        target = '/v2/' + args.repository + '/blobs/sha256:' + sha
        if args.phase == 'preload':
            client.upload(body)
        _, headers = client.call('HEAD', target, 200)
        if int(headers['content-length']) != len(body) or headers['docker-content-digest'] != 'sha256:' + sha:
            raise ValueError('corpus preflight mismatch')
        corpus.append(sha)
    rows = []
    if args.phase == 'matrix':
        with (args.output_dir / 'latencies.jsonl').open('x') as raw:
            for size in sizes:
                hotset = [client.upload(payload(args.seed, f'hot-{size}-{n}', size)) for n in range(args.hotset_objects)]
                for count in concurrency:
                    for phase in args.phases.split(','):
                        row = cell(args, size, count, phase, hotset, corpus, raw)
                        rows.append(row)
                        raw.flush()
                        (args.output_dir / 'summary.json').write_text(json.dumps({'rows': rows}, indent=2))
                        print(json.dumps(row), flush=True)
    client.close()
    result = {'ok': all(not row['errors'] and not row['cleanup_errors'] and not row['setup_errors'] for row in rows), 'rows': rows,
        'settings': {k: v for k, v in vars(args).items() if k not in ['jwt_file', 'ca_file', 'output_dir']},
        'load_model': 'closed loop; PUT is one OCI upload (POST plus final PUT); errors retained; no request retries',
        'quantiles': 'nearest rank; SHA256 read verification outside API timer; input generation inside wall throughput',
        'prepared_corpus_objects': len(corpus), 'prepared_corpus_logical_bytes': args.corpus_bytes}
    (args.output_dir / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
    return 0 if result['ok'] else 1


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception as error:
        print(json.dumps({'ok': False, 'error_type': type(error).__name__,
                          'status': getattr(error, 'status', None)}), flush=True)
        raise SystemExit(1)
