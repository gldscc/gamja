"""Offline correctness checks; performance results require the real verified-TLS target."""
import argparse
import collections
import http.client
import http.server
import importlib.util
import io
import json
import pathlib
import threading
import tempfile
import unittest

spec = importlib.util.spec_from_file_location('s3_load', pathlib.Path(__file__).with_name('run.py'))
load = importlib.util.module_from_spec(spec)
spec.loader.exec_module(load)

class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 16

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *_args):
        pass
    def do_PUT(self):
        data = self.rfile.read(int(self.headers['Content-Length']))
        with self.server.lock:
            self.server.requests += 1
            failed = self.server.requests % 7 == 0
            self.server.objects[self.path] = data
        self.send_response(503 if failed else 200)
        self.send_header('Content-Length', '0')
        self.end_headers()
    def do_HEAD(self):
        data = self.server.objects.get(self.path)
        self.send_response(200 if data is not None else 404)
        self.send_header('Content-Length', str(len(data)) if data is not None else '0')
        if data is not None:
            self.send_header('x-amz-meta-bench-sha256', load.digest(data))
        self.end_headers()
    def do_GET(self):
        data = self.server.objects[self.path]
        code = 200
        if self.headers.get('Range'):
            start, end = self.headers['Range'][6:].split('-')
            data = data[int(start):int(end) + 1]
            code = 206
        self.send_response(code)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

class Client:
    def __init__(self, address):
        self.address = address
    def connection(self, _field):
        return http.client.HTTPConnection(*self.address, timeout=2)
    def signed_headers(self, _credentials, _method, _path, _body, extras=None):
        return {'host': str(self.address[0]) + ':' + str(self.address[1]), **(extras or {})}

class Load(unittest.TestCase):
    def test_environment_defaults_are_typed_redacted_and_cli_wins(self):
        args = load.apply_environment(argparse.Namespace(), {'GAMJA_BENCH_S3_SAMPLES': '1234', 'GAMJA_BENCH_S3_MIN_SECONDS': '9', 'GAMJA_BENCH_S3_SIZES': '4096,65536', 'GAMJA_BENCH_S3_SEED': '17'})
        self.assertEqual((args.operations, args.min_seconds, args.sizes, args.seed), (1234, 9, '4096,65536', 17))
        self.assertEqual(args.max_seconds, 30)
        explicit = load.apply_environment(argparse.Namespace(seed=9, operations=25), {'GAMJA_BENCH_S3_SEED': 'private-invalid-value', 'GAMJA_BENCH_S3_SAMPLES': 'also-invalid'})
        self.assertEqual((explicit.seed, explicit.operations), (9, 25))
        for environment in [{'GAMJA_BENCH_S3_SAMPLES': 'private-invalid-value'}, {'GAMJA_BENCH_S3_TYPO': 'private-invalid-value'}, {'GAMJA_BENCH_S3_MIN_SECONDS': '\udcff'}]:
            with self.assertRaises(load.Failure) as caught:
                load.apply_environment(argparse.Namespace(), environment)
            self.assertNotIn('private-invalid-value', str(caught.exception))

    def test_normalizer_keeps_error_dominated_and_successful_populations_separate(self):
        spec = importlib.util.spec_from_file_location('s3_summary', pathlib.Path(__file__).with_name('summarize.py'))
        summary = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(summary)
        with tempfile.TemporaryDirectory() as root:
            raw = pathlib.Path(root) / 'raw.jsonl'
            observations = [{'case_id': 'cell', 'latency_ns': 1, 'status': 503, 'success': False}] * 99
            observations.append({'case_id': 'cell', 'latency_ns': 10000, 'status': 200, 'success': True})
            raw.write_text(''.join(json.dumps(row) + '\n' for row in observations))
            row = summary.summarize(raw)['rows'][0]
            self.assertEqual(row['errors'], 99)
            self.assertEqual(row['http_status_counts']['503'], 99)
            self.assertEqual(row['latency_all_attempts']['p99_ns'], 1)
            self.assertEqual(row['latency_successful_only']['p99_ns'], 10000)

    def test_corpus_preflight_rejects_missing_objects_before_any_matrix_artifacts(self):
        server = Server(('127.0.0.1', 0), Handler)
        server.objects = {'/objects/test/corpus/' + str(index): load.payload(17, 'corpus-' + str(index), 1024) for index in range(8)}
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        class Credentials:
            calls = 0
            def get(self, _lifetime):
                self.calls += 1
                return {}
        try:
            with tempfile.TemporaryDirectory() as root:
                args = argparse.Namespace(timeout_seconds=2, corpus_bytes=8192, corpus_object_bytes=1024, seed=17, bucket='objects', prefix='test', output_dir=pathlib.Path(root))
                credentials = Credentials()
                report = load.corpus_preflight(args, Client(server.server_address), credentials)
                self.assertTrue(report['ok'])
                self.assertEqual(report['checked_objects'], 8)
                self.assertEqual(report['confirmed_logical_bytes'], 8192)
                self.assertEqual(credentials.calls, 8)
                self.assertTrue(report['metadata_preconditioned'])
                del server.objects['/objects/test/corpus/7']
                with self.assertRaisesRegex(load.Failure, 'status=404'):
                    load.corpus_preflight(args, Client(server.server_address), credentials)
                failed = json.loads((pathlib.Path(root) / 'preflight.json').read_text())
                self.assertFalse(failed['ok'])
                self.assertEqual(failed['checked_objects'], 7)
                self.assertEqual(failed['head_attempts'], 8)
                self.assertEqual(failed['head_errors'], 1)
                self.assertFalse((pathlib.Path(root) / 'latencies.jsonl').exists())
                self.assertFalse((pathlib.Path(root) / 'events.jsonl').exists())
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

    def test_setup_error_reports_status_code_without_message_or_body(self):
        with self.assertRaises(load.Failure) as caught:
            load.setup_status(503, 200, 'PUT', b'<Error><Code>SlowDown</Code><Message>private-token-value</Message></Error>', 'corpus setup PUT failed')
        self.assertIn('status=503 s3_code=SlowDown', str(caught.exception))
        self.assertNotIn('private-token-value', str(caught.exception))

    def test_persistent_workers_count_errors_and_verify_full_corpus_ranges(self):
        server = Server(('127.0.0.1', 0), Handler)
        server.lock, server.requests, server.objects = threading.Lock(), 0, {}
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        args = argparse.Namespace(timeout_seconds=2, max_seconds=.4, min_seconds=.08, operations=10, hotset_objects=8, bucket='objects', prefix='test', pattern='unique', seed=17, write_generation=1, corpus_bytes=8192, corpus_object_bytes=1024)
        for index in range(8):
            server.objects['/objects/test/corpus/' + str(index)] = load.payload(17, 'corpus-' + str(index), 1024)
        client = Client(server.server_address)
        try:
            raw = io.StringIO()
            cell = load.Cell(args, client, {}, 512, 4, 'put', [], 'case', raw).run()
            self.assertGreaterEqual(cell['elapsed_seconds'], args.min_seconds)
            self.assertEqual(cell['attempted_api_ops'], cell['latency_all_attempts']['count'])
            self.assertEqual(cell['attempted_api_ops'], sum(cell['http_status_counts'].values()))
            self.assertGreater(cell['http_status_counts'].get('503', 0), 0)
            self.assertTrue(cell['errors'])
            self.assertEqual(len(raw.getvalue().splitlines()), cell['attempted_api_ops'])
            self.assertLessEqual(cell['connection_count'], 4)
            raw = io.StringIO()
            result = load.Cell(args, client, {}, 512, 4, 'range', [], 'range-case', raw).run()
            self.assertFalse(result['errors'])
            self.assertEqual(result['read_working_set'], 'uniform full background corpus')
            self.assertEqual(result['range_bytes'], 512)
            self.assertEqual(result['successful_api_ops'], result['attempted_api_ops'])
            self.assertTrue(all(json.loads(row)['status'] == 206 for row in raw.getvalue().splitlines()))
        finally:
            server.shutdown()
            server.server_close()
            thread.join()

if __name__ == '__main__':
    unittest.main()
