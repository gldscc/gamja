#!/usr/bin/env python3
"""Reproduce a quiescent native-owner point-RSS sample using a NEW regular image only."""
import datetime
import json
import os
import pathlib
import platform
import secrets
import socket
import subprocess
import sys
import tempfile
import time

binary = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else pathlib.Path(__file__).resolve().parents[6] / 'target/release/gamja'
with tempfile.TemporaryDirectory(prefix='gamja-rss-', dir='/tmp') as directory:
    root = pathlib.Path(directory)
    subprocess.run([str(binary), 'native', 'create-image', str(root / 'pool.img'), str(512 * 1024 * 1024)], check=True, capture_output=True)
    config = root / 'native.toml'
    config.write_text('''devices=["pool.img"]
control_socket="run/native.sock"
drain_timeout_seconds=15
max_blocking_workers=4
[auth]
bind="127.0.0.1:0"
public_origin="http://127.0.0.1:33333"
allow_insecure_loopback=true
bootstrap_admin_password_env="GAMJA_RSS_ADMIN_PASSWORD"
[s3]
bind="127.0.0.1:0"
work_directory="transient-s3"
request_timeout_seconds=2
max_object_bytes=1048576
max_spool_bytes=4194304
[s3.buckets]
shared=7
objects=8
[nfs]
bind="127.0.0.1:0"
dataset=7
create=true
lease_seconds=2
root_squash=true
''')
    environment = dict(os.environ, GAMJA_RSS_ADMIN_PASSWORD=secrets.token_urlsafe(32))
    with (root / 'stderr').open('w+') as log:
        process = subprocess.Popen([str(binary), 'native', 'serve', str(config)], env=environment, stdout=subprocess.DEVNULL, stderr=log)
        def control(operation):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
                connection.settimeout(20)
                connection.connect(str(root / 'run/native.sock'))
                connection.sendall((json.dumps({'operation': operation}) + '\n').encode())
                return json.loads(connection.makefile().readline(8193))
        try:
            deadline = time.monotonic() + 15
            while True:
                try:
                    control('status')
                    break
                except (OSError, ValueError):
                    if process.poll() is not None or time.monotonic() > deadline:
                        log.seek(0)
                        raise RuntimeError(log.read())
                    time.sleep(.02)
            samples = []
            started = time.monotonic()
            for delay in [0, 4, 10]:
                time.sleep(max(0, started + delay - time.monotonic()))
                rss = int(subprocess.check_output(['ps', '-o', 'rss=', '-p', str(process.pid)], text=True).strip())
                samples.append({'seconds_after_ready': delay, 'rss_kib': rss, 'rss_mib': round(rss / 1024, 3)})
            footprint = None
            if platform.system() == 'Darwin':
                command = ['/usr/bin/footprint', '-p', str(process.pid), '-f', 'bytes', '--swapped', '--noCategories']
                try:
                    summary = subprocess.run(command, capture_output=True, text=True, timeout=5)
                    footprint = {'command': command, 'exit_code': summary.returncode, 'stdout': summary.stdout, 'stderr': summary.stderr}
                except (OSError, subprocess.TimeoutExpired) as error:
                    footprint = {'command': command, 'unavailable': type(error).__name__}
            drained = control('drain')
            code = process.wait(timeout=20)
            print(json.dumps({'timestamp_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(), 'os': platform.platform(), 'architecture': platform.machine(), 'binary': str(binary), 'build': 'cargo build --release -p gamja (optimized)', 'features': 'native image512MiB; S3+NFS+auth initialized localadmin; OIDC unconfigured; Tokio current-thread max_blocking4; default Store memory32MiB/cache2MiB; NFS grace2s; quiescent identity+filesystem maintenance every1s', 'samples': samples, 'darwin_footprint': footprint, 'drain_ok': drained['ok'], 'exit_code': code, 'measurement': 'ps current point RSS in KiB (omits compressed pages on macOS); neither peak RSS nor Linux cgroup/pagecache; Darwin footprint captured separately if available'}, indent=2))
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
