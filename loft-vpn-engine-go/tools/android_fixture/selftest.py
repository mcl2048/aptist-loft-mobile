"""Exercise a built loopback fixture without reading or logging real node data."""

import argparse
import hashlib
import json
import signal
import socket
import subprocess
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit


def check(condition, stage):
    if not condition:
        raise RuntimeError(stage)


def check_manifest(directory):
    document = json.loads((directory / 'fixtures.json').read_text())
    public = (directory / 'certificate.pem').read_bytes()
    check(set(document) == {'schema', 'modes', 'certificatePem', 'targetHost', 'targetPort'}, 'manifest fields')
    check(document['schema'] == 1 and document['targetHost'] == 'loft-fixture.invalid' and document['targetPort'] == 80, 'target')
    check(document['certificatePem'].encode() == public and public.startswith(b'-----BEGIN CERTIFICATE-----'), 'certificate')
    check(b'PRIVATE KEY' not in public and len(public) < 4096, 'public material only')
    check([item['name'] for item in document['modes']] == ['direct', 'wss', 'h2', 'h3'], 'mode names')
    ports = {}
    seeds = set()
    for item in document['modes']:
        check(set(item) == {'name', 'uri'}, 'mode fields')
        uri = urlsplit(item['uri'])
        check(uri.scheme == 'hyraken-nw' and uri.hostname == socket.inet_ntoa(bytes([10, 0, 2, 2])), 'emulator endpoint')
        check(uri.port and uri.password is None and 32 <= len(uri.username) <= 256, 'authority')
        seeds.add(uri.username)
        ports[item['name']] = uri.port
        expected = {'sni': ['inner.invalid']}
        if item['name'] == 'wss':
            expected.update(websocket_cdn_mode=['1'], ws_host=['edge.invalid'], ws_server_name=['edge.invalid'])
        if item['name'] in ('h2', 'h3'):
            expected.update(http2_cdn_mode=['1'], h2_host=['edge.invalid'], h2_server_name=['edge.invalid'])
        if item['name'] == 'h3':
            expected.update(edge_http3=['1'])
        check(parse_qs(uri.query, keep_blank_values=True) == expected, 'carrier')
    check(len(seeds) == 1 and len(set(ports.values())) == 4, 'unique ports and shared material')
    print('schema + certificate verified, public PEM SHA256', hashlib.sha256(public).hexdigest())
    return ports


def run(race):
    helper = Path(__file__).resolve().parent
    module = helper.parents[1]
    root = module.parent
    directory = root / 'tmp/loftmobile-1223-01/android-fixture'
    manifest = directory / 'fixtures.json'
    certificate = directory / 'certificate.pem'
    original = certificate.stat() if certificate.exists() else None
    check(not manifest.exists(), 'another fixture may be using this output directory')
    binary = directory / ('launcher-race' if race else 'launcher')
    # Exercise both supported starting directories, plus root for a second owner.
    process = subprocess.Popen([str(binary)], cwd=helper if race else module,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    held = []
    try:
        deadline = time.monotonic() + 50
        while not manifest.exists() and process.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        check(manifest.exists() and process.poll() is None, 'fixture did not become ready')
        ports = check_manifest(directory)
        previous = manifest.read_bytes()
        duplicate = subprocess.run([str(binary)], cwd=root, capture_output=True, timeout=5)
        check(duplicate.returncode != 0 and manifest.read_bytes() == previous, 'concurrent ownership')
        # Leave unauthenticated connections pending when shutdown starts.
        for port in ports.values():
            held.append(socket.create_connection(('127.0.0.1', port), timeout=1))
        time.sleep(0.1)
    finally:
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
        try:
            output, errors = process.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            raise RuntimeError('shutdown timeout') from None
        finally:
            for connection in held:
                connection.close()
    check(process.returncode == 0 and not errors, 'shutdown or race check')
    check(not manifest.exists(), 'stale manifest')
    if original is None:
        check(not certificate.exists(), 'stale certificate')
    else:
        # Reading the public PEM can advance atime on some filesystems.
        current = certificate.stat()
        check((current.st_dev, current.st_ino, current.st_mtime_ns) ==
              (original.st_dev, original.st_ino, original.st_mtime_ns), 'preexisting certificate changed')
    expected = [f'probe HTTP 200 target verified {mode} {port}' for mode, port in ports.items()]
    check(output.decode().splitlines() == expected + ['ready', 'stopped and joined'], 'probe results or unexpected logging')
    for name, port in ports.items():
        with socket.socket() as check_tcp:
            check(check_tcp.connect_ex(('127.0.0.1', port)) != 0, 'TCP listener still open')
        if name == 'h3':
            with socket.socket(type=socket.SOCK_DGRAM) as check_udp:
                check_udp.bind(('127.0.0.1', port))
    print('HTTP 200 + stream target verified', ports, 'SIGTERM joined, all listeners released')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--race', action='store_true', help='use the launcher-race build')
    run(parser.parse_args().race)
