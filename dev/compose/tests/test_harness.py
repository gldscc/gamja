"""Offline harness checks; no Docker daemon/lifecycle access."""
import base64
import json
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest

HERE = pathlib.Path(__file__).resolve().parent

class Fixtures(unittest.TestCase):
    def test_real_openssl_signature_and_private_public_separation(self):
        with tempfile.TemporaryDirectory(prefix='gamja-e2e-fixture-') as root:
            directory = pathlib.Path(root) / 'fixture'
            result = subprocess.run([sys.executable, str(HERE / 'e2e.py'), 'prepare', '--fixtures-dir', str(directory)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stdout)
            evidence = json.loads(result.stdout)
            self.assertTrue(evidence['ok'])
            token = (directory / 'web-identity.jwt').read_text()
            self.assertNotIn(token, result.stdout)
            header, payload, signature = token.split('.')
            decoded = json.loads(base64.urlsafe_b64decode(payload + '=' * (-len(payload) % 4)))
            self.assertEqual(decoded['iss'], 'http://127.0.0.1:19090')
            self.assertEqual(decoded['aud'], 'gamja-compose-e2e')
            public = pathlib.Path(root) / 'public.pem'
            unsigned = pathlib.Path(root) / 'unsigned'
            sig = pathlib.Path(root) / 'signature'
            unsigned.write_bytes((header + '.' + payload).encode())
            sig.write_bytes(base64.urlsafe_b64decode(signature + '=' * (-len(signature) % 4)))
            subprocess.run(['openssl', 'pkey', '-in', str(directory / 'private.pem'), '-pubout', '-out', str(public)], check=True, capture_output=True)
            verified = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', str(public), '-rawin', '-in', str(unsigned), '-sigfile', str(sig)], capture_output=True)
            self.assertEqual(verified.returncode, 0)
            self.assertEqual(directory.stat().st_mode & 0o777, 0o700)
            self.assertEqual((directory / 'private.pem').stat().st_mode & 0o777, 0o600)
            self.assertEqual((directory / 'web-identity.jwt').stat().st_mode & 0o777, 0o600)
            names = {entry.name for entry in (directory / 'public').iterdir()}
            self.assertEqual(names, {'discovery.json', 'jwks.json', 'mapping.json', 'oidc_fixture.py'})
            overlay = json.loads((directory / 'compose.e2e.json').read_text())
            self.assertEqual(overlay['services']['gamja']['restart'], 'no')
            self.assertEqual(overlay['services']['oidc-fixture']['network_mode'], 'service:gamja')
            self.assertEqual(overlay['services']['gamja']['environment']['GAMJA_CONFIG__AUTH__ALLOW_INSECURE_LOOPBACK'], 'true')

    def test_status_errors_and_atomic_retry_state_do_not_expose_secrets(self):
        spec = importlib.util.spec_from_file_location('gamja_e2e', HERE / 'e2e.py')
        harness = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(harness)
        error = harness.status_failure('PUT', 501, b'<Error><Code>NotImplemented</Code><Message>private-token-material</Message></Error>')
        self.assertIn('status=501 s3_code=NotImplemented', str(error))
        self.assertNotIn('private-token-material', str(error))
        error = harness.status_failure('PUT', 403, b'<Error><Code>private-token-material</Code></Error>')
        self.assertIn('s3_code=unknown', str(error))
        self.assertNotIn('private-token-material', str(error))
        with tempfile.TemporaryDirectory() as root:
            path = pathlib.Path(root) / 'credentials.json'
            harness.write_json(path, {'secret_key': 'old'})
            with self.assertRaises(FileExistsError):
                harness.write_json(path, {'secret_key': 'new'})
            harness.write_json(path, {'secret_key': 'new'}, replace=True)
            self.assertEqual(json.loads(path.read_text()), {'secret_key': 'new'})
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual([item.name for item in pathlib.Path(root).iterdir()], ['credentials.json'])

    def test_error_output_does_not_print_untrusted_private_content(self):
        with tempfile.TemporaryDirectory() as root:
            result = subprocess.run([sys.executable, str(HERE / 'e2e.py'), 'basic', '--fixtures-dir', root, '--ca-file', root + '/missing-ca', '--password-file', root + '/missing-password'], capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0)
            evidence = json.loads(result.stdout)
            self.assertFalse(evidence['ok'])
            self.assertNotIn(root, result.stdout)
            self.assertEqual(result.stderr, '')

if __name__ == '__main__':
    unittest.main()
