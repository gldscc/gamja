#!/usr/bin/env python3
"""S3 control outage, live owner activation and matched load on an isolated Linux Docker host."""
import argparse
import concurrent.futures
import hashlib
import http.client
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import urllib.parse
import uuid
import xml.etree.ElementTree as ET

root = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(root / 'dev/compose/tests'))
from e2e import prepare, ROLE, CLIENT_ID, openssl
sys.path.insert(0, str(root / 'dev/benchmarks/transfers'))
from run import signed_headers

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--context', required=True, help='Dedicated Docker context for the test')
parser.add_argument('--image', default='gamja:control-verification')
parser.add_argument('--control-image', default='gamja-control-plane:control-verification')
parser.add_argument('--smoke', action='store_true', help='Run outage and recovery without load cells')
args = parser.parse_args()
context = args.context
image = args.image
control_image = args.control_image
run_id = 'storage-control-' + uuid.uuid4().hex[:10]
label = 'gamja.test=' + run_id
network = run_id

def named(role):
    return f'{run_id}-{role}'

authconf = """[auth]
bind="127.0.0.1:9400"
public_origin="http://127.0.0.1"
allow_insecure_loopback=true
"""
runtime = root / '.runtime'
runtime.mkdir(exist_ok=True)
tmp = tempfile.TemporaryDirectory(prefix='storage-control-', dir=runtime)
work = Path(tmp.name)
containers = set()
volumes = set()
created_network = False

def docker(*args, check=True):
    command = ['docker', '--context', context, *map(str, args)]
    return subprocess.run(command, capture_output=True, text=True, timeout=60, check=check)

def write(path, data):
    path.write_text(json.dumps(data) if isinstance(data, (list, dict)) else data)

def start(name, files, *args, publish=(), host=None):
    network_opts = ['--network', f'container:{named(host)}'] if host else ['--network', network]
    ips = {'sc-control': '10.95.66.10', 'sc-first': '10.95.66.11', 'sc-second': '10.95.66.12', 'sc-gateway': '10.95.66.13'}
    if not host:
        network_opts += ['--ip', ips[name], '--network-alias', name]
    for port in publish:
        network_opts += ['-p', f'127.0.0.1::{port}']
    binary = image
    user = ['--user', '0']
    mount = ['-v', f'{named(name)}:/data']
    if name == 'sc-control':
        binary = control_image
        user = []
        mount = ['-v', f'{named(name)}:/state']
    elif host:
        binary = 'python:3.13-alpine'
        mount = []
    docker('run', '-d', *user, '--label', label, '--name', named(name), *network_opts,
           '-v', f'{files}:/test:ro', *mount, binary, *args)
    containers.add(name)

def stop(name):
    docker('kill', named(name))
    docker('rm', named(name))
    containers.remove(name)

def control(name, *argv, check=True):
    return docker('exec', named(name), '/usr/local/bin/gamja', *argv, check=check)

def ready(name):
    for attempt in range(100):
        response = control(name, 'native', 'control', '/data/run/owner.sock', 'status', check=False)
        if response.returncode == 0:
            return json.loads(response.stdout)
        if docker('inspect', '-f', '{{.State.Running}}', named(name)).stdout.strip() == 'false':
            raise AssertionError(docker('logs', named(name)).stderr)
        time.sleep(.07)
    raise AssertionError(docker('logs', named(name)).stderr)

def cp_call(files, *argv, check=True):
    return docker('run', '--rm', '--label', label, '--user', '0', '--network', network,
                  '-v', f'{files}:/test:ro', control_image, *argv, check=check)


def cp_probe():
    for _ in range(20):
        result = cp_call(work / 'gateway', 'probe', '/test/client.json', check=False)
        if result.returncode == 0:
            return
        if docker('inspect', '-f', '{{.State.Running}}', named('sc-control')).stdout.strip() == 'false':
            break
        time.sleep(.05)
    raise AssertionError(docker('logs', named('sc-control')).stderr)

def http_request(port, method, path, body=b'', headers=None, conn=None):
    own = conn is None
    conn = conn or http.client.HTTPConnection('127.0.0.1', port, timeout=15)
    try:
        conn.request(method, path, body, headers or {})
        reply = conn.getresponse()
        return reply.status, reply.read()
    finally:
        if own:
            conn.close()

def hostport(target):
    return int(docker('port', named('sc-gateway'), f'{target}/tcp').stdout.strip().split(':')[-1])

def credentials():
    body = urllib.parse.urlencode({
        'Action': 'AssumeRoleWithWebIdentity', 'Version': '2011-06-15',
        'RoleArn': ROLE, 'RoleSessionName': 'storage-control', 'DurationSeconds': '900',
        'WebIdentityToken': (work / 'identity/web-identity.jwt').read_text(),
    })
    for _ in range(50):
        req = docker('exec',named('sc-idp'),'python','-c',
                     'import sys,urllib.request; print(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:9400/sts",sys.argv[1].encode())).read().decode())',
                     body,check=False)
        if req.returncode == 0:
            doc = ET.fromstring(req.stdout)
            return {name: doc.find(f'.//{{*}}{xml}').text for name, xml in
                    [('access_key','AccessKeyId'),('secret_key','SecretAccessKey'),('session_token','SessionToken')]}
        time.sleep(.08)
    raise AssertionError(req.stderr)

def s3(auth, method, key, body=b''):
    port = hostport(9000)
    headers = signed_headers(auth, f'127.0.0.1:{port}', method, key, hashlib.sha256(body).hexdigest())
    return http_request(port, method, key, body, headers)

def bench(auth, trial, spread):
    port = hostport(9000)
    jobs, expected, acked = [], {}, set()
    for i in range(120):
        prefix = 'z' if spread and i % 2 else 'a'
        key = f'/objects/{prefix}-bench-{trial}-{i:03d}'
        data = os.urandom(1 << 20)
        digest = hashlib.sha256(data).hexdigest()
        jobs.append((key, data, digest))
        expected[key] = digest
    for method in ['PUT', 'GET']:
        requests = []
        for key, data, digest in jobs:
            if method == 'GET' and key not in acked:
                continue
            payload = data if method == 'PUT' else b''
            headers = signed_headers(auth, f'127.0.0.1:{port}', method, key,
                                     digest if method == 'PUT' else hashlib.sha256(b'').hexdigest())
            requests.append((key, payload, headers))
        def lane(index):
            conn = http.client.HTTPConnection('127.0.0.1', port, timeout=15)
            samples = []
            try:
                for key, payload, headers in requests[index::4]:
                    t0 = time.monotonic()
                    code, body = http_request(port, method, key, payload, headers, conn)
                    elapsed = (time.monotonic() - t0) * 1000
                    if code == 200 and method == 'GET':
                        assert hashlib.sha256(body).hexdigest() == expected[key]
                    samples.append((key, code, elapsed))
            finally:
                conn.close()
            return samples
        with concurrent.futures.ThreadPoolExecutor(4) as threads:
            t0 = time.monotonic()
            samples = [row for lane_result in threads.map(lane, range(4)) for row in lane_result]
            wall = time.monotonic() - t0
        success = sorted(elapsed for key, code, elapsed in samples if code == 200)
        if method == 'PUT':
            acked.update(key for key, code, _ in samples if code == 200)
        i = (len(success) * 99 + 99) // 100 - 1
        print(json.dumps(dict(trial=trial, owners=2 if spread else 1, method=method, concurrency=4,
                              success=len(success), attempts=len(samples), mib_s=round(len(success)/wall, 2),
                              p99_ms=round(success[i], 3))), flush=True)

try:
    docker('network', 'create', '--label', label, '--subnet', '10.95.66.0/24', network)
    created_network = True
    for role in ['control','first','second','gateway']:
        name = 'sc-' + role
        docker('volume', 'create', '--label', label, named(name))
        volumes.add(name)
        (work / role).mkdir()
        if role != 'control':
            docker('run', '--rm', '--label', label, '--user', '0', '--network', 'none',
                   '-v', f'{named(name)}:/data', image, 'native', 'create-image', '/data/pool.img', str(1024 << 20))
    prepare(argparse.Namespace(fixtures_dir=work/'identity', issuer='http://127.0.0.1:19090',
                              auth_url='https://localhost', s3_url='https://localhost'))
    ca, cakey = work / 'ca.crt', work / 'ca.key'
    openssl('req','-x509','-newkey','rsa:2048','-nodes','-subj','/CN=storage-control-test',
            '-keyout',cakey,'-out',ca,'-days','1')
    for role, san in [('control','DNS:sc-control'),('first','IP:10.95.66.11'),
                      ('second','IP:10.95.66.12'),('gateway','DNS:sc-gateway')]:
        directory = work / role
        ext = directory/'ext.cnf'
        write(ext, f'subjectAltName={san}\nextendedKeyUsage=serverAuth,clientAuth\n')
        openssl('req','-newkey','rsa:2048','-nodes','-subj',f'/CN=sc-{role}',
                '-keyout',directory/'tls.key','-out',directory/'leaf.csr')
        openssl('x509','-req','-in',directory/'leaf.csr','-CA',ca,'-CAkey',cakey,
                '-CAcreateserial','-extfile',ext,'-days','1','-out',directory/'tls.crt')
        (directory/'ca.crt').write_bytes(ca.read_bytes())
        write(directory/'peer-token', 's' * 48)
    cp_tls = dict(ca_file='/test/ca.crt',certificate_file='/test/tls.crt',key_file='/test/tls.key')
    write(work/'control/server.json',dict(bind='0.0.0.0:9444',state='/state/topology.redb',
                                         token_file='/test/control-token',admin_token_file='/test/admin-token',tls=cp_tls))
    write(work/'control/control-token','c' * 48)
    write(work/'control/admin-token','a' * 48)
    # Synthetic test key mounted read-only for the image's nonroot service.
    (work/'control/tls.key').chmod(0o444)
    write(work/'gateway/control-token','c' * 48)
    write(work/'gateway/client.json',dict(address='sc-control:9444',token_file='/test/control-token',tls=cp_tls))
    common = 'devices=["/data/pool.img"]\ncontrol_socket="/data/run/owner.sock"\n'
    peer_tls = 'ca_file="/test/ca.crt"\ncertificate_file="/test/tls.crt"\nkey_file="/test/tls.key"\n'
    for role,start_key,end_key in [('first','','end="m"\n'),('second','m','')]:
        write(work/role/'native.toml', common + authconf + f"""
[object_routing]
epoch=1
[object_routing.owner]
bind="0.0.0.0:19100"
token_file="/test/peer-token"
dataset=1
start="{start_key}"
{end_key}[object_routing.owner.tls]
{peer_tls}
""")
    write(work/'gateway/mapping.json',json.loads((work/'identity/public/mapping.json').read_text()))
    gateway = common + 'control_plane="/test/client.json"\n' + authconf + f"""
mapping_files=["/test/mapping.json"]
[auth.oidc]
issuer="http://127.0.0.1:19090"
client_id="{CLIENT_ID}"
allowed_algorithms=["EdDSA"]
[s3]
bind="0.0.0.0:9000"
work_directory="/data/s3"
remote_whole_reads=true
[s3.buckets]
objects=1
[object_routing]
epoch=1
[[object_routing.datasets]]
dataset=1
[[object_routing.datasets.ranges]]
start=""
shard=0
address="10.95.66.11:19100"
token_file="/test/peer-token"
[object_routing.datasets.ranges.tls]
{peer_tls}
[[object_routing.datasets.ranges]]
start="m"
shard=1
reserved=true
"""
    write(work/'gateway/native.toml',gateway)
    write(work/'gateway/candidate.toml',gateway.replace('reserved=true',
           'address="10.95.66.12:19100"\ntoken_file="/test/peer-token"\n[object_routing.datasets.ranges.tls]\n'+peer_tls))
    start('sc-control',work/'control','serve','/test/server.json')
    cp_probe()
    start('sc-first',work/'first','native','serve','/test/native.toml')
    ready('sc-first')
    start('sc-gateway',work/'gateway','native','serve','/test/native.toml',publish=(9000,))
    gw = ready('sc-gateway')
    start('sc-idp',work/'identity/public','python','/test/oidc_fixture.py','--directory','/test',host='sc-gateway')
    auth = credentials()
    assert s3(auth,'PUT','/objects/apple',b'approved before outage')[0] == 200
    docker('exec', named('sc-gateway'), 'sh', '-c',
           'test -x /usr/local/bin/gamja && test ! -e /usr/local/bin/control-plane')
    docker('exec', named('sc-control'), 'sh', '-c',
           'test -x /usr/local/bin/control-plane && test ! -e /usr/local/bin/gamja')
    if not args.smoke:
        bench(auth, 'before', False)

    stop('sc-control')
    start('sc-second',work/'second','native','serve','/test/native.toml')
    second = ready('sc-second')
    as_bytes = lambda group: list(bytes.fromhex(group))
    owner = dict(pool=as_bytes(second['group']), address='10.95.66.12:19100',
                 dataset=1, epoch=1, start='m', end=None)
    placement = dict(gateway_pool=as_bytes(gw['group']), shard=1, owner=owner)
    write(work/'gateway/placement.json',placement)
    operator = work/'operator'
    operator.mkdir()
    for name in ['ca.crt','tls.crt','tls.key','control-token','client.json']:
        (operator/name).write_bytes((work/'gateway'/name).read_bytes())
    write(operator/'admin-token','a'*48)
    write(operator/'owner.json',owner)
    write(operator/'placement.json',placement)
    def admin(op, record, check=True):
        return cp_call(operator, op, '/test/client.json', f'/test/{record}.json',
                       '/test/admin-token', check=check)
    def activate(check=True):
        return control('sc-gateway','native','activate-object-range','/data/run/owner.sock',
                       '/test/candidate.toml','/test/placement.json',check=check)
    assert admin('register','owner',check=False).returncode != 0
    assert admin('place','placement',check=False).returncode != 0
    assert activate(check=False).returncode != 0
    assert s3(auth,'PUT','/objects/zebra',b'blocked')[0] == 503
    assert s3(auth,'PUT','/objects/apricot',b'approved during outage')[0] == 200
    assert s3(auth,'GET','/objects/apple') == (200,b'approved before outage')
    start('sc-control',work/'control','serve','/test/server.json')
    cp_probe()
    admin('register','owner')
    admin('place','placement')
    activate()
    assert s3(auth,'PUT','/objects/zebra',b'new owner')[0] == 200
    assert s3(auth,'GET','/objects/zebra') == (200,b'new owner')
    if not args.smoke:
        for trial, spread in [('a1',False),('b1',True),('b2',True),('a2',False)]:
            bench(auth,trial,spread)

    stop('sc-control')
    stop('sc-idp')
    stop('sc-gateway')
    stop('sc-second')
    start('sc-second',work/'second','native','serve','/test/native.toml')
    ready('sc-second')
    start('sc-gateway',work/'gateway','native','serve','/test/native.toml',publish=(9000,))
    ready('sc-gateway')
    start('sc-idp',work/'identity/public','python','/test/oidc_fixture.py','--directory','/test',host='sc-gateway')
    auth = credentials()
    for key,body in [('apple',b'approved before outage'),('apricot',b'approved during outage'),('zebra',b'new owner')]:
        assert s3(auth,'GET','/objects/'+key) == (200,body)
    print('Linux network isolation and mTLS verified; ACK recovery passed with authority offline', flush=True)
except BaseException:
    for name in sorted(containers):
        output = docker('logs', '--tail', '30', named(name), check=False)
        print(name, output.stdout, output.stderr, file=sys.stderr)
    raise
finally:
    for name in sorted(containers, key=lambda n: n != 'sc-idp'):
        docker('rm','-f',named(name),check=False)
    for name in volumes:
        docker('volume','rm',named(name),check=False)
    if created_network:
        docker('network','rm',network,check=False)
    tmp.cleanup()
    for resource in ('container', 'volume', 'network'):
        remaining = docker(resource, 'ls', '-q', '--filter', f'label={label}').stdout.strip()
        assert not remaining, f'{resource} resources remain under {label} to clean up: {remaining}'
