#!/usr/bin/env python3
"""Verified HTTPS and real SigV4 Compose test client. Docker lifecycle belongs to the caller."""
import argparse
import base64
import datetime
import gzip
import hashlib
import hmac
import http.client
import json
import os
import pathlib
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import xml.etree.ElementTree as ET

MAX_RESPONSE = 4 * 1024 * 1024
ROLE = 'arn:aws:iam::123456789012:role/compose-e2e'
CLIENT_ID = 'gamja-compose-e2e'
KID = 'gamja-compose-e2e-key'

class Failure(Exception):
    pass

def require(value, message):
    if not value:
        raise Failure(message)

def write_json(path, value, mode=0o600, replace=False):
    if not replace:
        with path.open('x', encoding='utf-8') as output:
            os.chmod(path, mode)
            json.dump(value, output, indent=2)
            output.write('\n')
        return
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent, prefix='.state-', delete=False) as output:
            temporary = pathlib.Path(output.name)
            os.chmod(temporary, mode)
            json.dump(value, output, indent=2)
            output.write('\n')
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()

SAFE_S3_CODES = {'NotImplemented', 'SignatureDoesNotMatch', 'AccessDenied', 'InvalidArgument', 'InvalidRequest', 'NoSuchKey', 'NoSuchBucket', 'InvalidAccessKeyId', 'AuthorizationHeaderMalformed', 'InvalidToken', 'ExpiredToken', 'EntityTooLarge', 'RequestTimeTooSkewed', 'BadDigest', 'InternalError', 'ServiceUnavailable', 'SlowDown', 'MethodNotAllowed', 'InvalidPart', 'NoSuchUpload'}

def status_failure(method, status, data):
    code = 'none'
    try:
        element = ET.fromstring(data).find('.//{*}Code')
        if element is not None and element.text:
            code = element.text if element.text in SAFE_S3_CODES else 'unknown'
    except ET.ParseError:
        pass
    return Failure('unexpected HTTP status for ' + method + ': status=' + str(status) + ' s3_code=' + code)

def read_json(path):
    require(path.stat().st_size <= MAX_RESPONSE, 'test-state file exceeds bound')
    return json.loads(path.read_text())

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()

def openssl(*arguments):
    result = subprocess.run(['openssl', *map(str, arguments)], capture_output=True, timeout=15)
    require(result.returncode == 0, 'OpenSSL fixture operation failed')
    return result.stdout

def prepare(args):
    directory = args.fixtures_dir.resolve()
    directory.mkdir(mode=0o700, parents=False, exist_ok=False)
    public = directory / 'public'
    public.mkdir(mode=0o755)
    issuer = args.issuer.rstrip('/')
    require(issuer == 'http://127.0.0.1:19090', 'fixture issuer must be isolated shared-netns loopback')
    key = directory / 'private.pem'
    openssl('genpkey', '-algorithm', 'ED25519', '-out', key)
    os.chmod(key, 0o600)
    public_der = openssl('pkey', '-in', key, '-pubout', '-outform', 'DER')
    prefix = bytes.fromhex('302a300506032b6570032100')
    require(len(public_der) == 44 and public_der.startswith(prefix), 'unexpected Ed25519 SPKI encoding')
    write_json(public / 'jwks.json', {'keys': [{'kty': 'OKP', 'crv': 'Ed25519', 'kid': KID, 'alg': 'EdDSA', 'use': 'sig', 'x': b64(public_der[12:])}]}, 0o444)
    write_json(public / 'discovery.json', {'issuer': issuer, 'authorization_endpoint': issuer + '/unused-authorize', 'token_endpoint': issuer + '/unused-token', 'jwks_uri': issuer + '/jwks', 'code_challenge_methods_supported': ['S256']}, 0o444)
    write_json(public / 'mapping.json', {'role_arn': ROLE, 'issuer': issuer, 'groups_any': ['compose-e2e'], 'enabled': True, 'console_admin': False, 'policy_json': json.dumps({'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': 's3:*', 'Resource': ['arn:aws:s3:::objects', 'arn:aws:s3:::objects/*']}]}, separators=(',', ':'))}, 0o444)
    fixture_source = pathlib.Path(__file__).with_name('oidc_fixture.py').read_bytes()
    (public / 'oidc_fixture.py').write_bytes(fixture_source)
    os.chmod(public / 'oidc_fixture.py', 0o444)
    now = int(time.time())
    claims = {'iss': issuer, 'sub': 'compose-e2e-person', 'aud': CLIENT_ID, 'iat': now - 60, 'exp': now + 4 * 3600, 'groups': ['compose-e2e']}
    unsigned = (b64(json.dumps({'alg': 'EdDSA', 'typ': 'JWT', 'kid': KID}, separators=(',', ':')).encode()) + '.' + b64(json.dumps(claims, separators=(',', ':')).encode())).encode()
    message = directory / 'signing-input'
    signature = directory / 'signature'
    message.write_bytes(unsigned)
    os.chmod(message, 0o600)
    openssl('pkeyutl', '-sign', '-inkey', key, '-rawin', '-in', message, '-out', signature)
    token = unsigned.decode() + '.' + b64(signature.read_bytes())
    (directory / 'web-identity.jwt').write_text(token)
    os.chmod(directory / 'web-identity.jwt', 0o600)
    message.unlink()
    signature.unlink()
    os.chmod(public, 0o555)
    overlay = {'services': {'gamja': {'restart': 'no', 'stop_grace_period': '125s', 'environment': {'GAMJA_CONFIG__AUTH__ALLOW_INSECURE_LOOPBACK': 'true', 'GAMJA_CONFIG__AUTH__OIDC__ISSUER': issuer, 'GAMJA_CONFIG__AUTH__OIDC__CLIENT_ID': CLIENT_ID, 'GAMJA_CONFIG__AUTH__OIDC__ALLOWED_ALGORITHMS': '["EdDSA"]', 'GAMJA_CONFIG__AUTH__MAPPING_FILES': '["/test-fixtures/mapping.json"]', 'GAMJA_CONFIG__S3__REQUEST_TIMEOUT_SECONDS': '45', 'GAMJA_CONFIG__DRAIN_TIMEOUT_SECONDS': '90'}, 'volumes': [{'type': 'bind', 'source': str(public), 'target': '/test-fixtures', 'read_only': True}]}, 'oidc-fixture': {'image': 'python:3.13-alpine', 'network_mode': 'service:gamja', 'depends_on': {'gamja': {'condition': 'service_started'}}, 'read_only': True, 'cap_drop': ['ALL'], 'security_opt': ['no-new-privileges:true'], 'pids_limit': 16, 'mem_limit': '48m', 'environment': {'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONUNBUFFERED': '1'}, 'command': ['python', '/fixtures/oidc_fixture.py', '--directory', '/fixtures'], 'volumes': [{'type': 'bind', 'source': str(public), 'target': '/fixtures', 'read_only': True}], 'restart': 'no'}}}
    write_json(directory / 'compose.e2e.json', overlay)
    write_json(directory / 'settings.json', {'auth_url': args.auth_url.rstrip('/'), 's3_url': (args.s3_url or args.auth_url).rstrip('/'), 'issuer': issuer})
    return {'phase': 'prepare', 'fixture_overlay': str(directory / 'compose.e2e.json'), 'private_fixtures': True, 'public_only_mount': True}

class Client:
    def __init__(self, directory, ca_file):
        self.directory = directory
        self.settings = read_json(directory / 'settings.json')
        self.context = ssl.create_default_context(cafile=str(ca_file))
        for field in ['auth_url', 's3_url']:
            url = urllib.parse.urlsplit(self.settings[field])
            require(url.scheme == 'https' and url.hostname == 'localhost' and not url.username and url.path == '' and not url.query and not url.fragment, 'test endpoint must be an HTTPS localhost origin')
    def connection(self, field):
        url = urllib.parse.urlsplit(self.settings[field])
        return http.client.HTTPSConnection(url.hostname, url.port or 443, timeout=100, context=self.context)
    def request(self, field, method, path, body=b'', headers=None, expected=200):
        connection = self.connection(field)
        try:
            headers = headers or {}
            # Omit Accept-Encoding unless explicitly tested. http.client.request otherwise
            # injects identity, masking a proxy's implicit gzip negotiation/decompression.
            connection.putrequest(method, path, skip_host=any(key.lower() == 'host' for key in headers), skip_accept_encoding=True)
            for key, value in headers.items():
                connection.putheader(key, value)
            if not any(key.lower() == 'content-length' for key in headers):
                connection.putheader('Content-Length', str(len(body)))
            connection.endheaders(body)
            response = connection.getresponse()
            data = response.read(MAX_RESPONSE + 1)
            require(len(data) <= MAX_RESPONSE, 'HTTP response exceeds test bound')
            if response.status != expected:
                raise status_failure(method, response.status, data)
            return data, dict(response.getheaders())
        finally:
            connection.close()
    def signed_headers(self, credentials, method, path, body, extras=None):
        url = urllib.parse.urlsplit(self.settings['s3_url'])
        now = datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
        payload = hashlib.sha256(body).hexdigest()
        headers = {'host': url.netloc, 'x-amz-date': now, 'x-amz-content-sha256': payload, 'x-amz-security-token': credentials['session_token']}
        headers.update({key.lower(): value for key, value in (extras or {}).items()})
        parsed = urllib.parse.urlsplit(path)
        query = urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
        canonical_query = '&'.join(urllib.parse.quote(key, safe='-_.~') + '=' + urllib.parse.quote(value, safe='-_.~') for key, value in sorted(query))
        names = ';'.join(sorted(headers))
        canonical_headers = ''.join(key + ':' + ' '.join(headers[key].strip().split()) + '\n' for key in sorted(headers))
        canonical = '\n'.join([method, parsed.path, canonical_query, canonical_headers, names, payload])
        scope = now[:8] + '/us-east-1/s3/aws4_request'
        to_sign = 'AWS4-HMAC-SHA256\n' + now + '\n' + scope + '\n' + hashlib.sha256(canonical.encode()).hexdigest()
        key = ('AWS4' + credentials['secret_key']).encode()
        for part in [now[:8], 'us-east-1', 's3', 'aws4_request']:
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        signature = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
        headers['authorization'] = 'AWS4-HMAC-SHA256 Credential=' + credentials['access_key'] + '/' + scope + ', SignedHeaders=' + names + ', Signature=' + signature
        return headers
    def s3(self, credentials, method, path, body=b'', extras=None, expected=200):
        return self.request('s3_url', method, path, body, self.signed_headers(credentials, method, path, body, extras), expected)

def credentials_path(directory):
    return directory / 'credentials.json'

def basic(args):
    require(args.retry_basic or not credentials_path(args.fixtures_dir).exists(), 'private basic state exists; use explicit --retry-basic')
    client = Client(args.fixtures_dir, args.ca_file)
    with args.password_file.open('rb') as secret:
        password = secret.read(1027)
    if password.endswith(b'\r\n'):
        password = password[:-2]
    elif password.endswith(b'\n'):
        password = password[:-1]
    require(0 < len(password) <= 1024, 'invalid private password fixture')
    origin = client.settings['auth_url']
    body = json.dumps({'username': 'admin', 'password': password.decode()}).encode()
    data, headers = client.request('auth_url', 'POST', '/auth/local/login', body, {'Origin': origin, 'Content-Type': 'application/json'})
    session = json.loads(data)
    cookie = next((value for key, value in headers.items() if key.lower() == 'set-cookie'), '')
    require('HttpOnly' in cookie and 'SameSite=Strict' in cookie and 'Secure' in cookie, 'HTTPS admin cookie attributes missing')
    require(bool(session.get('csrf_token')), 'admin session missing CSRF')
    token = (args.fixtures_dir / 'web-identity.jwt').read_text().strip()
    encoded = urllib.parse.urlencode({'Action': 'AssumeRoleWithWebIdentity', 'Version': '2011-06-15', 'RoleArn': ROLE, 'RoleSessionName': 'compose-client', 'WebIdentityToken': token, 'DurationSeconds': '3600'}).encode()
    data, _ = client.request('auth_url', 'POST', '/sts', encoded, {'Content-Type': 'application/x-www-form-urlencoded'})
    tree = ET.fromstring(data)
    def element(name):
        found = tree.find('.//{*}' + name)
        require(found is not None and found.text is not None, 'STS response missing required field')
        return found.text
    credentials = {'access_key': element('AccessKeyId'), 'secret_key': element('SecretAccessKey'), 'session_token': element('SessionToken')}
    write_json(credentials_path(args.fixtures_dir), credentials, replace=args.retry_basic)
    payload = b'compose native durable bytes\x00\xff\n' * 47
    client.s3(credentials, 'PUT', '/objects/e2e-persistent', payload)
    data, headers = client.s3(credentials, 'HEAD', '/objects/e2e-persistent')
    require(data == b'', 'HEAD returned body')
    require(int(next(value for key, value in headers.items() if key.lower() == 'content-length')) == len(payload), 'HEAD content length changed')
    data, _ = client.s3(credentials, 'GET', '/objects/e2e-persistent')
    require(data == payload, 'GET bytes differ')
    data, _ = client.s3(credentials, 'GET', '/objects/e2e-persistent', extras={'Range': 'bytes=9-48'}, expected=206)
    require(data == payload[9:49], 'range bytes differ')
    data, _ = client.s3(credentials, 'GET', '/objects?list-type=2&prefix=e2e-')
    require('e2e-persistent' in data.decode(), 'list omitted object')
    client.s3(credentials, 'PUT', '/objects/e2e-delete', b'delete me')
    client.s3(credentials, 'DELETE', '/objects/e2e-delete', expected=204)
    client.s3(credentials, 'GET', '/objects/e2e-delete', expected=404)
    compressed = gzip.compress(b'gzip object bytes are stored unchanged\n' * 1024, mtime=0)
    client.s3(credentials, 'PUT', '/objects/e2e-gzip', compressed, extras={'Content-Encoding': 'gzip', 'Content-Type': 'application/octet-stream'})
    data, _ = client.s3(credentials, 'GET', '/objects/e2e-gzip')
    require(data == compressed, 'gzip bytes transformed during implicit proxy negotiation')
    data, _ = client.s3(credentials, 'GET', '/objects/e2e-gzip', extras={'Accept-Encoding': 'gzip'})
    require(data == compressed, 'gzip bytes transformed by proxy or object path')
    write_json(args.fixtures_dir / 'objects.json', {'persistent_sha256': hashlib.sha256(payload).hexdigest(), 'gzip_sha256': hashlib.sha256(compressed).hexdigest()}, replace=args.retry_basic)
    return {'phase': 'basic', 'verified_https_admin_login': True, 'strict_secure_cookie': True, 'verified_external_jwt_to_sts': True, 'sigv4_operations': ['PUT', 'HEAD', 'GET', 'range', 'list', 'DELETE'], 'gzip_bytes_preserved': True, 'gzip_without_accept_encoding': True, 'gzip_with_accept_encoding': True}

def verify(args):
    client = Client(args.fixtures_dir, args.ca_file)
    credentials = read_json(credentials_path(args.fixtures_dir))
    expected = read_json(args.fixtures_dir / 'objects.json')
    for name, digest in [('e2e-persistent', expected['persistent_sha256']), ('e2e-gzip', expected['gzip_sha256'])]:
        data, _ = client.s3(credentials, 'GET', '/objects/' + name)
        require(hashlib.sha256(data).hexdigest() == digest, 'persisted object changed after owner restart')
    drained = args.fixtures_dir / 'drained-object.json'
    if drained.exists():
        expected = read_json(drained)
        data, _ = client.s3(credentials, 'GET', '/objects/e2e-inflight')
        require(hashlib.sha256(data).hexdigest() == expected['sha256'], 'in-flight PUT missing after completed drain/restart')
    return {'phase': 'verify', 'persisted_credentials_valid': True, 'persistent_and_gzip_objects_verified': True, 'inflight_object_verified': drained.exists()}

def argv_file(path):
    value = read_json(path)
    require(isinstance(value, list) and 1 <= len(value) <= 64 and all(isinstance(part, str) and len(part) <= 4096 for part in value), 'invalid command argv fixture')
    return value

def assert_owner_exit(command_file):
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        result = subprocess.run(argv_file(command_file), capture_output=True, timeout=10)
        require(result.returncode == 0, 'owner exit inspection command failed')
        text = result.stdout.decode().strip()
        try:
            value = json.loads(text)
            values = value if isinstance(value, list) else [value]
        except json.JSONDecodeError:
            values = [json.loads(line) for line in text.splitlines() if line.strip()]
        require(len(values) == 1 and isinstance(values[0], dict), 'owner exit inspection must select exactly one container')
        state = values[0]
        if state.get('State') == 'exited':
            require(state.get('ExitCode') == 0, 'owner exited unsuccessfully')
            return
        time.sleep(.1)
    raise Failure('owner did not exit after durable drain')

def stopped(args):
    assert_owner_exit(args.exit_command_json)
    return {'phase': 'stopped', 'owner_exit_zero': True}

def wait_accepted(command_file):
    command = argv_file(command_file)
    started = time.monotonic()
    deadline = started + 5
    while time.monotonic() < deadline:
        try:
            result = subprocess.run(command, capture_output=True, timeout=max(.05, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            break
        if result.returncode == 0:
            return time.monotonic() - started
        time.sleep(min(.05, max(0, deadline - time.monotonic())))
    raise Failure('backend did not accept the initial 65536-byte spool prefix within 5s')

def drain(args):
    client = Client(args.fixtures_dir, args.ca_file)
    credentials = read_json(credentials_path(args.fixtures_dir))
    ready_command = argv_file(args.ready_command_json)
    ready = subprocess.run(ready_command, capture_output=True, timeout=10)
    require(ready.returncode == 0, 'owner not ready before in-flight drain')
    payload = bytes(range(256)) * 4096
    headers = client.signed_headers(credentials, 'PUT', '/objects/e2e-inflight', payload)
    headers['Content-Length'] = str(len(payload))
    connection = client.connection('s3_url')
    command = None
    started = time.monotonic()
    try:
        connection.putrequest('PUT', '/objects/e2e-inflight', skip_host=True, skip_accept_encoding=True)
        for key, value in headers.items():
            connection.putheader(key, value)
        connection.endheaders()
        connection.send(payload[:65536])
        # A successful TCP/TLS send does not prove that the backend admitted the PUT.
        # The caller's read-only stat command must observe the partial spool first.
        acceptance_wait_seconds = wait_accepted(args.accepted_command_json)
        # With the PUT occupying one upstream, this creates a separate Caddy->S3
        # keepalive connection that is idle when drain begins.
        client.s3(credentials, 'HEAD', '/objects/e2e-persistent')
        command = subprocess.Popen(argv_file(args.drain_command_json), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        deadline = time.monotonic() + 15
        observed_not_ready = False
        while time.monotonic() < deadline:
            require(command.poll() is None, 'drain returned before in-flight upload could finish')
            ready = subprocess.run(ready_command, capture_output=True, timeout=10)
            if ready.returncode != 0 and b'process probe is not healthy' in ready.stderr:
                observed_not_ready = True
                break
            time.sleep(.1)
        require(observed_not_ready, 'did not observe owner draining before upload completion')
        require(command.poll() is None, 'drain did not wait for active upload')
        for offset in range(65536, len(payload), 65536):
            connection.send(payload[offset:offset + 65536])
            time.sleep(.01)
        response = connection.getresponse()
        data = response.read(MAX_RESPONSE + 1)
        require(len(data) <= MAX_RESPONSE, 'HTTP response exceeds test bound')
        if response.status != 200:
            raise status_failure('PUT', response.status, data)
        upload_finished = time.monotonic()
        try:
            output, _ = command.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            raise Failure('drain did not finish promptly after PUT 200 (test bound 8s)') from None
        require(command.returncode == 0, 'owner control drain command failed')
        lines = output.decode().strip().splitlines()
        require(bool(lines), 'drain returned no typed reply')
        reply = json.loads(lines[-1])
        require(reply.get('ok') is True and reply.get('phase') == 'drained', 'owner did not acknowledge durable drain')
        after_upload_drain_seconds = time.monotonic() - upload_finished
        require(after_upload_drain_seconds <= 8, 'drain waited too long after PUT 200 (test bound 8s)')
        assert_owner_exit(args.exit_command_json)
        write_json(args.fixtures_dir / 'drained-object.json', {'sha256': hashlib.sha256(payload).hexdigest(), 'bytes': len(payload)})
        return {'phase': 'drain', 'upload_started_before_drain': True, 'backend_acceptance_barrier': True, 'accepted_body_bytes_min': 65536, 'acceptance_wait_seconds': round(acceptance_wait_seconds, 3), 'idle_upstream_prewarmed': True, 'readiness_dropped_before_completion': True, 'drain_waited_for_upload': True, 'inflight_put_status': response.status, 'durable_drain_ack': True, 'owner_exit_zero': True, 'generation': reply.get('generation'), 'after_upload_drain_seconds': round(after_upload_drain_seconds, 3), 'test_post_upload_bound_seconds': 8, 'elapsed_seconds': round(time.monotonic() - started, 3)}
    finally:
        connection.close()
        if command is not None and command.poll() is None:
            command.kill()
            command.communicate(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='phase', required=True)
    prepare_parser = sub.add_parser('prepare')
    prepare_parser.add_argument('--fixtures-dir', type=pathlib.Path, required=True)
    prepare_parser.add_argument('--auth-url', default='https://localhost:19443')
    prepare_parser.add_argument('--s3-url', help='Use only when the test deploys S3 on a separate origin')
    prepare_parser.add_argument('--issuer', default='http://127.0.0.1:19090')
    for phase in ['basic', 'verify', 'drain']:
        item = sub.add_parser(phase)
        item.add_argument('--fixtures-dir', type=pathlib.Path, required=True)
        item.add_argument('--ca-file', type=pathlib.Path, required=True)
        if phase == 'basic':
            item.add_argument('--password-file', type=pathlib.Path, required=True)
            item.add_argument('--retry-basic', action='store_true', help='explicitly replace only private credential/object test state after a failed attempt')
        if phase == 'drain':
            item.add_argument('--drain-command-json', type=pathlib.Path, required=True)
            item.add_argument('--ready-command-json', type=pathlib.Path, required=True)
            item.add_argument('--accepted-command-json', type=pathlib.Path, required=True)
            item.add_argument('--exit-command-json', type=pathlib.Path, required=True)
    stopped_parser = sub.add_parser('stopped')
    stopped_parser.add_argument('--exit-command-json', type=pathlib.Path, required=True)
    args = parser.parse_args()
    try:
        result = globals()[args.phase](args)
        result['ok'] = True
        print(json.dumps(result, sort_keys=True))
    except Failure as error:
        print(json.dumps({'ok': False, 'phase': args.phase, 'error': str(error)}, sort_keys=True))
        return 1
    except Exception as error:
        # Do not expose a response body, password, JWT, credential, URL query or command output.
        print(json.dumps({'ok': False, 'phase': args.phase, 'error_type': type(error).__name__}, sort_keys=True))
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
