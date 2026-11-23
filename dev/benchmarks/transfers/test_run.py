import hashlib
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

HERE = pathlib.Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('transfer_probe', HERE / 'run.py')
run = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = run
spec.loader.exec_module(run)


class TransferTests(unittest.TestCase):
    def test_sender_reads_only_configured_buffer_and_prefix(self):
        endpoint = run.Endpoint('registry', 'https://localhost:5000', None, 4096, 10, None, basic='Basic test')
        class Source:
            def __init__(self):
                self.requests = []
            def read(self, size):
                self.requests.append(size)
                return b'x' * size
        class Connection:
            def __init__(self):
                self.sent = 0
            def send(self, data):
                self.sent += len(data)
        source, connection = Source(), Connection()
        self.assertEqual(endpoint.send_file(connection, source, 131073), 131073)
        self.assertEqual(connection.sent, 131073)
        self.assertLessEqual(max(source.requests), 4096)
        self.assertEqual(source.requests[-1], 1)

    def test_download_is_streamed_verified_and_failure_body_not_exposed(self):
        with tempfile.TemporaryDirectory() as directory:
            recorder = run.Recorder(pathlib.Path(directory))
            endpoint = run.Endpoint('registry', 'https://localhost:5000', None, 4096, 10, recorder, basic='Basic test')
            payload = b'opaque' * 3000
            class Response:
                status = 200
                def __init__(self):
                    self.source, self.requests = io.BytesIO(payload), []
                def read(self, size):
                    self.requests.append(size)
                    return self.source.read(size)
                def getheaders(self):
                    return []
                def close(self):
                    pass
            class Connection:
                sock = None
                def getresponse(self):
                    return response
                def close(self):
                    pass
            response, connection = Response(), Connection()
            with mock.patch.object(endpoint, 'connect', return_value=connection):
                endpoint.request('get', 0, 'GET', '/v2/test/blobs/a', 200,
                    expected_bytes=len(payload), expected_sha=hashlib.sha256(payload).hexdigest())
                response.status = 429
                with self.assertRaisesRegex(run.Failure, 'status=429'):
                    endpoint.request('failure', 0, 'GET', '/v2/test/blobs/a', 200)
            self.assertLessEqual(max(response.requests), 4096)
            self.assertEqual(recorder.rows[1]['status'], 429)
            self.assertFalse(recorder.rows[1]['ok'])
            report = recorder.finish({}, [])
            self.assertEqual(report['failed_attempts'], 1)

    def test_range_requires_matching_start_end_and_total(self):
        with tempfile.TemporaryDirectory() as directory:
            recorder = run.Recorder(pathlib.Path(directory))
            endpoint = run.Endpoint('registry', 'https://localhost:5000', None, 4096, 10, recorder, basic='Basic test')
            payload = b'data'
            expected_range = 'bytes 2-5/8192'
            checksum = hashlib.sha256(payload).hexdigest()

            def request(content_range, expected_sha=checksum):
                headers = [] if content_range is None else [('Content-Range', content_range)]
                response = mock.Mock(status=206)
                response.getheaders.return_value = headers
                response.read.side_effect = [payload, b'']
                connection = mock.Mock(sock=None)
                connection.getresponse.return_value = response
                with mock.patch.object(endpoint, 'connect', return_value=connection):
                    return endpoint.request('range', 0, 'GET', '/v2/test/blobs/a', 206,
                        extras={'range': 'bytes=2-5'}, expected_bytes=len(payload),
                        expected_sha=expected_sha, expected_content_range=expected_range)

            self.assertEqual(request(expected_range)['content-range'], expected_range)
            self.assertTrue(recorder.rows[-1]['sha256_verified'])
            for invalid in (None, 'bytes 1-5/8192', 'bytes 2-6/8192', 'bytes 2-5/8193'):
                with self.subTest(content_range=invalid):
                    with self.assertRaisesRegex(run.Failure, 'Content-Range differs'):
                        request(invalid)
                    self.assertEqual(recorder.rows[-1]['status'], 206)
                    self.assertFalse(recorder.rows[-1]['ok'])
            with self.assertRaisesRegex(run.Failure, 'SHA256 differs'):
                request(expected_range, run.EMPTY_SHA)
            self.assertEqual(recorder.finish({}, [])['failed_attempts'], 5)

    def test_targets_fail_closed_and_digest_query_preserves_location(self):
        endpoint = run.Endpoint('registry', 'https://localhost:5000', None, 4096, 10, None, basic='Basic test')
        for location in ['https://elsewhere/v2/a', 'http://localhost:5000/v2/a', '/v2/a#fragment', '/v2/a\r\n']:
            with self.assertRaises(run.Failure):
                endpoint.target(location)
        self.assertEqual(endpoint.target('https://localhost:5000/v2/a?state=ok'), '/v2/a?state=ok')
        self.assertEqual(run.add_digest('/v2/a?state=ok', 'ab'), '/v2/a?state=ok&digest=sha256%3Aab')
        with self.assertRaises(run.Failure):
            run.add_digest('/v2/a?digest=existing', 'ab')

    def test_numeric_environment_defaults_have_cli_precedence_without_mutation(self):
        required = ['--s3-url', 'https://localhost:1', '--registry-url', 'https://localhost:2',
                    '--username', 'writer', '--repository', 'test/transfers', '--ca-file', 'ca',
                    '--credentials-file', 'creds', '--jwt-file', 'jwt', '--new-output', 'new']
        parser = run.parser({'GAMJA_BENCH_TRANSFER_BYTES': '1048576', 'GAMJA_BENCH_TRANSFER_CONCURRENCY': '1'})
        defaults = parser.parse_args(required)
        self.assertEqual((defaults.bytes, defaults.concurrency), (1048576, 1))
        explicit = parser.parse_args(required + ['--bytes', '2097152', '--concurrency', '2'])
        self.assertEqual((explicit.bytes, explicit.concurrency), (2097152, 2))

    def test_unexpected_exception_is_logged_as_class_without_secret_message(self):
        with tempfile.TemporaryDirectory() as directory:
            recorder = run.Recorder(pathlib.Path(directory))
            def failed():
                raise RuntimeError('private token must not appear')
            with self.assertRaises(RuntimeError):
                recorder.measure('registry', 'bad', 0, failed)
            recorder.finish({}, [], RuntimeError('private token must not appear'))
            raw = (pathlib.Path(directory) / 'raw.jsonl').read_text()
            report = (pathlib.Path(directory) / 'report.json').read_text()
            self.assertNotIn('private token', raw + report)
            self.assertEqual(json.loads(raw)['error'], 'RuntimeError')

if __name__ == '__main__':
    unittest.main()
