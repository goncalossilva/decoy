"""Loopback functional test: cargo build --locked && python3 tests/clients.py.

Requires OpenSSL 3, curl, and Node with --use-env-proxy. Set DECOY_TEST_BINARY
to test a different Decoy executable. Add --browser firefox or --browser camoufox
(repeatable) for native forms. Browser runs need NSS certutil (DECOY_TEST_CERTUTIL
overrides it) and playwright-core (or set DECOY_TEST_PLAYWRIGHT to its index.mjs).
Set DECOY_TEST_CAMOUFOX to the Camoufox binary. For Firefox, set either
DECOY_TEST_FIREFOX to the executable or PLAYWRIGHT_BROWSERS_PATH to an absolute
path to the populated cache; browser runs use a fresh HOME and working directory.
LD_LIBRARY_PATH is forwarded for browser runs.
"""

import argparse
import base64
import http.client
import json
import os
import secrets
import socket
import ssl
import subprocess as sp
import threading
import time
import uuid
from contextlib import ExitStack, closing, contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qsl, urlencode

TESTS = Path(__file__).resolve().parent
BINARY = TESTS.parent / 'target/debug/decoy'
HOST = '127.0.0.1'
TIMEOUT = 5
FIELDS = {'user': 'DECOY_USERNAME', 'pass': 'DECOY_PASSWORD', 'copy': 'DECOY_SECRET'}
FORM = [('pass', 'DECOY_PASSWORD'), ('copy', 'DECOY_SECRET'), ('copy', 'literal +&')]
NAMED = {'pass': 'DECOY_PASSWORD_STAGING_ADMIN'}


def run(browsers):
    with TemporaryDirectory(prefix='decoy-test-') as tmp, ExitStack() as stack:
        workdir = Path(tmp)
        upstream_ca, leaf = certificates(workdir)
        wrong_ca, wrong_leaf = certificates(workdir, prefix='wrong-name-', san='DNS:wrong.invalid')
        _, untrusted_leaf = certificates(workdir, prefix='unknown-ca-')
        bundle = workdir / 'upstream-bundle.pem'
        bundle.write_bytes(upstream_ca.read_bytes() + wrong_ca.read_bytes())

        hits, ports, items = [], {}, []
        for role, cert, name, punctuation in (
            ('tunnel', leaf, None, ''),
            ('single', leaf, 'Default', '.-_~+/=='),
            ('shared', leaf, 'Staging Admin', ':"\\ +&%=?#'),
            ('wrong-name', wrong_leaf, 'Wrong name', ''),
            ('unknown-ca', untrusted_leaf, 'Unknown CA', ''),
        ):
            server = stack.enter_context(tls_origin(Origin, cert))
            server.role, server.hits = role, hits
            port = ports[role] = server.server_port
            if role == 'tunnel':
                items.extend([
                    {**login_item('Archived', port, ''), 'archivedDate': '2025-01-01T00:00:00Z'},
                    # Even login-shaped data in a non-login item must not select the origin.
                    {**login_item('Not a login', port, ''), 'type': 2},
                ])
                continue
            item = login_item(name, port, punctuation)
            items.append(item)
            server.login = item['login']
            if role == 'single':
                server.login['uris'].extend([
                    {'uri': f'https://localhost:{port}'},
                    {'uri': f"https://{HOST}:{ports['tunnel']}", 'match': 5},
                ])
            if role == 'shared':
                user = login_item('User', port, '')
                items.append(user)
                server.user_login = user['login']

        decoy = stack.enter_context(running_decoy(workdir, items, bundle))
        curl(decoy, ports)
        node(decoy, ports)
        python_client(decoy, ports)
        check(hits.count(('shared', 'POST', '/user-email')) == 1, 'ambiguous email reached the origin')
        hits.clear()
        print('PASS curl, Node and Python: Bearer, token, Basic, header, JSON, ordered form, native and named aliases')

        _, peer = request(decoy, ports['tunnel'], '/raw', ca=upstream_ca,
                          headers={'Authorization': 'Bearer DECOY_SECRET'})
        check(peer == ssl.PEM_cert_to_DER_cert(leaf.read_text()), 'tunnel did not present the origin leaf')
        _, peer = request(decoy, ports['single'], '/bearer', headers={'Authorization': 'Bearer DECOY_SECRET'})
        check(peer != ssl.PEM_cert_to_DER_cert(leaf.read_text()), 'intercept presented the origin leaf')
        fragmented_handshake(decoy, ports['single'])
        check(hits == [('tunnel', 'GET', '/raw'), ('single', 'GET', '/bearer')], 'unexpected TLS test requests')
        hits.clear()
        for role in ('wrong-name', 'unknown-ca'):
            status, _ = request(decoy, ports[role], '/bearer',
                                headers={'Authorization': 'Bearer DECOY_SECRET'}, expect=None)
            check(status == 502 and not hits, f'{role}: expected 502 and no origin requests, got {status} and {hits}')
        print('PASS TLS: unchanged tunnel, trusted IP and fragmented DNS interception, upstream verification')

        request(decoy, ports['single'], '/hop?binary=%FF', headers={'Connection': 'X-Hop', 'X-Hop': 'DECOY_TOTP'})
        check(hits == [('single', 'GET', '/hop?binary=%FF')], 'binary query changed')
        hits.clear()
        request(decoy, ports['single'], '/reject?binary=%FF%44ECOY_SECRET', expect=400)
        request(decoy, ports['single'], '/reject', form=True, body=b'v=' + b'"' * 350000, expect=413)
        request(decoy, ports['single'], '/reject', body=b'x', expect=415,
                headers={'Content-Type': 'text/plain', 'X-Code': 'DECOY_TOTP'})
        request(decoy, ports['single'], 'https://other.invalid/reject',
                headers={'Authorization': 'Bearer DECOY_SECRET'}, expect=403)

        rejected = (
            ('ambiguous', ports['shared'], {'headers': {'Authorization': 'Bearer DECOY_PASSWORD'}}),
            ('unknown', ports['single'], {'headers': {'Authorization': 'Bearer DECOY_PASSWORD_UNKNOWN'}}),
            ('wrong origin', ports['single'], {'data': NAMED}),
            ('mismatched Host', ports['single'], {'headers': {'Host': f"{HOST}:{ports['shared']}",
                                                            'Authorization': 'Bearer DECOY_PASSWORD'}}),
            ('malformed JSON', ports['single'], {'body': b'{"pass":"DECOY_PASSWORD"'}),
            ('duplicate key', ports['single'], {'body': rb'{"p":"a","\u0070":"DECOY_SECRET"}'}),
            ('malformed Basic', ports['single'], {'headers': {'Authorization': 'Basic !'}}),
            ('bad escape', ports['single'], {'form': True, 'body': b'name=%xy&pass=DECOY_SECRET'}),
            ('invalid UTF-8', ports['single'], {'form': True, 'body': b'name=%ff&pass=DECOY_SECRET'}),
            ('compressed', ports['single'], {'data': FIELDS, 'headers': {'Content-Encoding': 'gzip'}}),
            ('missing TOTP', ports['single'], {'headers': {'X-Code': 'DECOY_TOTP'}}),
            ('OTP alias without TOTP', ports['single'], {'data': {'one-time-code': '000000'}, 'form': True}),
        )
        for reason, port, kwargs in rejected:
            status, _ = request(decoy, port, '/reject', expect=None, **kwargs)
            check(400 <= status < 500, f'{reason}: expected 4xx, got {status}')
            check(not hits, f'{reason}: rejection reached the origin: {hits}')
        print('PASS proxy rejection: ' + ', '.join(reason for reason, _, _ in rejected))

        for name in browsers:
            browser(decoy, ports, name)
            expected = [(role, method, path)
                        for role, path in (('single', '/email'), ('single', '/login'),
                                           ('shared', '/named-email'), ('shared', '/user-email'))
                        for method in ('GET', 'POST')]
            expected.append(('shared', 'GET', '/user-email'))  # The ambiguous POST is not forwarded.
            check(hits == expected, f'{name}: unexpected origin requests: {hits}')
            hits.clear()
            print(f'PASS {name}: native text, email, and password aliases')


@dataclass(frozen=True)
class Decoy:
    workdir: Path
    proxy_port: int
    api_port: int
    token: str
    pid: int

    @property
    def ca(self):
        return self.workdir / 'state/ca.pem'

    @property
    def proxy_url(self):
        return f'http://{HOST}:{self.proxy_port}'


@contextmanager
def running_decoy(workdir, items, upstream_ca, *, sync_seconds=None, email=False, expected_log=b'',
                  public_dir=None, public_roots=None, expect_startup_failure=False):
    """Start the prebuilt binary in a caller-owned private tempdir with the fake bw."""
    workdir = Path(workdir).resolve()
    fake_bw = TESTS / 'bw'
    check(fake_bw.is_file() and not fake_bw.is_symlink() and os.access(fake_bw, os.X_OK),
          f'need executable fake CLI: {fake_bw}')
    binary = Path(os.environ.get('DECOY_TEST_BINARY', BINARY)).resolve()
    check(binary.is_file() and os.access(binary, os.X_OK),
          f'need executable {binary}; run cargo build --locked or set DECOY_TEST_BINARY')
    (workdir / 'items.json').write_text(json.dumps(items))
    env = isolated_env(workdir)
    env['PATH'] = str(TESTS) + os.pathsep + env['PATH']
    token = secrets.token_hex(24)
    values = {'API_TOKEN': token, 'BW_PASSWORD': secrets.token_hex(24)}
    if email:
        values['BW_EMAIL'] = f'{secrets.token_hex(12)}@example.invalid'
    else:
        values.update(BW_CLIENTID=secrets.token_hex(24), BW_CLIENTSECRET=secrets.token_hex(24))
    for key, value in values.items():
        path = workdir / key.lower()
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w') as file:
            file.write(value + '\n')
        env[f'DECOY_{key}_FILE'] = str(path)
    if sync_seconds is not None:
        env['DECOY_SYNC_SECONDS'] = str(sync_seconds)
    if public_dir is not None:
        env['DECOY_PUBLIC_DIR'] = str(public_dir)
    if public_roots is not None:
        env['DECOY_PUBLIC_ROOTS'] = str(public_roots)
    # Hold the unused BW server address without listening, so it cannot be a real vault.
    with bound_socket() as bw, (workdir / 'decoy.log').open('w+b') as log:
        with bound_socket() as proxy, bound_socket() as api:
            proxy_port, api_port = proxy.getsockname()[1], api.getsockname()[1]
        env.update(DECOY_STATE_DIR=str(workdir / 'state'), DECOY_UPSTREAM_CA=str(Path(upstream_ca).resolve()),
                   DECOY_BW_SERVER=f'http://{HOST}:{bw.getsockname()[1]}',
                   DECOY_PROXY_ADDR=f'{HOST}:{proxy_port}', DECOY_API_ADDR=f'{HOST}:{api_port}')
        options = dict(cwd=workdir, env=env, stdin=sp.DEVNULL, umask=0o077 if public_dir else -1)
        if expect_startup_failure:
            # Both listeners would hit AddrInUse if startup got as far as binding.
            env['DECOY_PROXY_ADDR'] = env['DECOY_API_ADDR'] = f'{HOST}:{bw.getsockname()[1]}'
            result = sp.run([binary], **options, capture_output=True, timeout=TIMEOUT)
            check(result.returncode == 1 and result.stderr and b'AddrInUse' not in result.stderr,
                  f'expected rejection before listening: {public_dir=}, {public_roots=}, {result.stderr=}')
            yield
            return
        proc = sp.Popen([binary], **options, stdout=log, stderr=sp.STDOUT)
        decoy = Decoy(workdir, proxy_port, api_port, token, proc.pid)
        try:
            wait_for_decoy(proc, decoy)
            yield decoy
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=TIMEOUT)
            except sp.TimeoutExpired:
                proc.kill()
                proc.wait()
        log.seek(0)
        check(log.read() == expected_log, 'unexpected Decoy log output')


def wait_for_decoy(proc, decoy):
    pending = {decoy.proxy_port, decoy.api_port}
    deadline = time.monotonic() + 10
    while proc.poll() is None and time.monotonic() < deadline:
        for port in tuple(pending):
            try:
                with socket.create_connection((HOST, port), timeout=0.1):
                    pending.remove(port)
            except OSError:
                pass
        if not pending and decoy.ca.is_file():
            return
        time.sleep(0.05)
    raise RuntimeError(f'Decoy did not become ready (exit={proc.poll()}, pending ports={pending})')


def bound_socket():
    sock = socket.socket()
    sock.bind((HOST, 0))
    return sock


def isolated_env(workdir):
    return {'PATH': os.environ.get('PATH', os.defpath), 'HOME': str(workdir), 'TMPDIR': str(workdir)}


@contextmanager
def tls_origin(handler, leaf):
    with ThreadingHTTPServer((HOST, 0), handler) as server:
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(leaf, leaf.with_suffix('.key'))
        server.socket = tls.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
        threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True).start()
        try:
            yield server
        finally:
            server.shutdown()


def certificates(workdir, *, prefix='', san=f'IP:{HOST}'):
    ca, leaf = workdir / f'{prefix}upstream-ca.pem', workdir / f'{prefix}origin.pem'
    for cert, extensions in (
        (ca, ['-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign']),
        (leaf, ['-CA', ca, '-CAkey', ca.with_suffix('.key'), '-addext', f'subjectAltName={san}',
                '-addext', 'extendedKeyUsage=serverAuth']),
    ):
        sp.run(['openssl', 'req', '-config', os.devnull, '-x509', '-newkey', 'ec', '-pkeyopt',
                'ec_paramgen_curve:prime256v1', '-noenc', '-days', '1', '-subj', f'/CN={cert.stem}',
                '-keyout', cert.with_suffix('.key'), '-out', cert, *extensions],
               env=isolated_env(workdir), check=True, timeout=TIMEOUT, stdout=sp.DEVNULL, stderr=sp.PIPE)
    ca.with_suffix('.key').unlink()
    return ca, leaf


def login_item(name, port, punctuation):
    return {'id': str(uuid.uuid4()), 'type': 1, 'name': name,
            'login': {'uris': [{'uri': f'https://{HOST}:{port}/foo'}],
                      'username': secrets.token_hex(6) + '+test@example.invalid',
                      'password': secrets.token_hex(12) + punctuation, 'totp': None}}


class Origin(BaseHTTPRequestHandler):
    timeout = TIMEOUT

    def handle(self):
        try:
            super().handle()
        except ssl.SSLError:
            # The proxy aborts these TLS handshakes before any HTTP request.
            if self.server.role not in ('wrong-name', 'unknown-ca'):
                raise

    def log_message(self, *_):
        pass

    def do_GET(self):
        role = self.server.role
        self.server.hits.append((role, 'GET', self.path))
        auth = self.headers.get('Authorization')
        if role == 'tunnel':
            self.reply(204 if self.path == '/raw' and auth == 'Bearer DECOY_SECRET' else 422)
            return
        if self.path == '/hop?binary=%FF':
            self.send_response_only(204 if 'X-Hop' not in self.headers else 422)
            self.send_header('Connection', 'close, X-Hop')
            self.send_header('X-Hop', 'private to origin connection')
            self.end_headers()
            return
        if self.is_login():
            kind = 'text' if self.path == '/login' else 'email'
            self.reply(200, f'''<!doctype html><link rel="icon" href="data:,">
                <form method="post">
                  <label>Username <input type="{kind}" name="user" required></label>
                  <label>Password <input type="password" name="pass" required></label>
                  <label>Confirm <input type="password" name="copy" required></label>
                  <button>Sign in</button>
                </form>'''.encode(), 'text/html; charset=utf-8')
            return
        login = self.server.login
        expected_auth = {
            '/bearer': ('Authorization', 'Bearer ' + login['password']),
            '/token': ('Authorization', 'token ' + login['password']),
            '/basic': ('Authorization', basic(login['username'], login['password'])),
            '/header': ('X-Api-Key', login['password']),
        }.get(self.path)
        self.reply(204 if role == 'single' and expected_auth and
                   self.headers.get(expected_auth[0]) == expected_auth[1] else 422)

    def do_POST(self):
        role = self.server.role
        self.server.hits.append((role, 'POST', self.path))
        mime = self.headers.get_content_type()
        login_form = self.is_login()
        if login_form:
            valid_format = mime == 'application/x-www-form-urlencoded'
        elif role == 'shared' and self.path == '/named':
            valid_format = mime in ('application/json', 'application/x-www-form-urlencoded')
        else:
            valid_format = role == 'single' and ((self.path, mime) in (
                ('/json', 'application/json'), ('/form', 'application/x-www-form-urlencoded')))
        if not valid_format:
            self.reply(422)
            return
        login = self.server.user_login if self.path == '/user-email' else self.server.login
        expected = {'pass': login['password']} if self.path == '/named' else {
            'user': login['username'], 'pass': login['password'], 'copy': login['password'],
        }
        body = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        try:
            if mime == 'application/json':
                ok = json.loads(body) == expected
            else:
                pairs = list(expected.items())
                if self.path == '/form':
                    pairs.append(('copy', 'literal +&'))
                ok = parse_qsl(body.decode(), keep_blank_values=True) == pairs
        except ValueError:
            ok = False
        if ok and login_form:
            self.reply(200, b'Signed in')
        else:
            self.reply(204 if ok else 422)

    def is_login(self):
        return ((self.server.role == 'single' and self.path in ('/email', '/login')) or
                (self.server.role == 'shared' and self.path in ('/named-email', '/user-email')))

    def reply(self, status, body=b'', mime='text/plain'):
        self.send_response_only(status)
        if body:
            self.send_header('Content-Type', mime)
            self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)


def curl(decoy, ports):
    def send(port, path, *args):
        result = sp.run(['curl', '-q', '--silent', '--show-error', '--max-time', str(TIMEOUT),
                         '--noproxy', '', '--proxy', decoy.proxy_url, '--cacert', decoy.ca,
                         '--output', os.devnull, '--write-out', '%{http_code}',
                         *args, f'https://{HOST}:{port}{path}'], cwd=decoy.workdir,
                        env=isolated_env(decoy.workdir), check=True, timeout=TIMEOUT + 1, stdout=sp.PIPE)
        check(result.stdout == b'204', f'{path}: expected 204, got {result.stdout.decode()}')

    def form(fields):
        return [arg for key, value in fields for arg in ('--data-urlencode', f'{key}={value}')]

    single = ports['single']
    send(single, '/basic', '--user', 'decoy:Decoy123456!')
    send(single, '/form', *form([('user', 'user@decoy.invalid'), *FORM]))
    send(ports['shared'], '/named', *form(NAMED.items()))


def python_client(decoy, ports):
    single = ports['single']
    request(decoy, single, '/bearer', headers={'Authorization': 'Bearer DECOY_PASSWORD'})
    request(decoy, single, '/token', headers={'Authorization': 'token DECOY_SECRET'})
    request(decoy, single, '/basic', headers={'Authorization': basic('DECOY_USERNAME', 'DECOY_SECRET')})
    request(decoy, single, '/header', headers={'X-Api-Key': 'DECOY_SECRET'})
    request(decoy, single, '/json', data=FIELDS)
    request(decoy, single, '/form', data=[('user', 'DECOY_EMAIL'), *FORM], form=True)
    shared = ports['shared']
    request(decoy, shared, '/named', data=NAMED)
    native = {'user': 'user+user@decoy.invalid', 'pass': 'Decoy123456!user', 'copy': 'Decoy123456!user'}
    request(decoy, shared, '/user-email', data=native, form=True, expect=200)
    request(decoy, shared, '/user-email', data={**native, 'user': 'user@decoy.invalid'}, form=True, expect=409)


def request(decoy, port, path, *, headers=None, data=None, form=False, body=None, ca=None, expect=204):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=ca or decoy.ca)
    if data is not None:
        body = urlencode(data) if form else json.dumps(data)
    headers = {'Host': f'{HOST}:{port}', **(headers or {})}
    if body is not None:
        headers.setdefault('Content-Type', 'application/x-www-form-urlencoded' if form else 'application/json')
    with closing(http.client.HTTPSConnection(HOST, decoy.proxy_port, context=context, timeout=TIMEOUT)) as conn:
        conn.set_tunnel(HOST, port)
        conn.connect()
        peer = conn.sock.getpeercert(binary_form=True)
        conn.request('POST' if body is not None else 'GET', path, body, headers)
        res = conn.getresponse()
        check('X-Hop' not in res.headers, 'hop-by-hop response header forwarded')
        status = res.status
    check(expect is None or status == expect, f'{path}: expected {expect}, got {status}')
    return status, peer


def fragmented_handshake(decoy, port):
    # A short first read on CONNECT must not switch a listed origin to a raw tunnel.
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    ctx = ssl.create_default_context(cafile=decoy.ca)
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname='localhost')
    with closing(http.client.HTTPConnection(HOST, decoy.proxy_port, timeout=TIMEOUT)) as conn:
        conn.set_tunnel('localhost', port)
        conn.connect()
        first = True
        while True:
            try:
                tls.do_handshake()
                return
            except ssl.SSLWantReadError:
                if first:
                    conn.sock.sendall(outgoing.read(1))
                    time.sleep(0.05)
                    first = False
                conn.sock.sendall(outgoing.read())
                data = conn.sock.recv(16384)
                check(data, 'connection closed during fragmented TLS handshake')
                incoming.write(data)


def basic(user, password):
    return 'Basic ' + base64.b64encode(f'{user}:{password}'.encode()).decode()


def node(decoy, ports):
    env = {**isolated_env(decoy.workdir), 'HTTPS_PROXY': decoy.proxy_url, 'NODE_EXTRA_CA_CERTS': str(decoy.ca)}
    sp.run(['node', '--use-env-proxy', TESTS / 'fetch.mjs', str(ports['single']), str(ports['shared'])],
           env=env, cwd=decoy.workdir, check=True, timeout=35)


def browser(decoy, ports, name):
    home = decoy.workdir / name
    profile = home / 'profile'
    profile.mkdir(parents=True)
    env = {**isolated_env(home), 'MOZ_DISABLE_NONLOCAL_CONNECTIONS': '1'}
    for key in ('PLAYWRIGHT_BROWSERS_PATH', 'LD_LIBRARY_PATH'):
        if key in os.environ:
            env[key] = os.environ[key]
    executable = os.environ.get(f'DECOY_TEST_{name.upper()}', '')
    check(name != 'camoufox' or executable, 'set DECOY_TEST_CAMOUFOX to the Camoufox executable')
    playwright = os.environ.get('DECOY_TEST_PLAYWRIGHT', '')
    certutil = os.environ.get('DECOY_TEST_CERTUTIL', 'certutil')
    if os.sep in certutil:
        certutil = str(Path(certutil).resolve())
    certdb = [certutil, '-d', f'sql:{profile}']
    sp.run([*certdb, '-N', '--empty-password'], env=env, cwd=home, check=True, timeout=TIMEOUT)
    sp.run([*certdb, '-A', '-n', 'decoy-test', '-t', 'C,,', '-i', decoy.ca],
           env=env, cwd=home, check=True, timeout=TIMEOUT)
    sp.run(['node', TESTS / 'forms.mjs', str(ports['single']), str(ports['shared']), str(decoy.proxy_port),
            profile, str(Path(playwright).resolve()) if playwright else '',
            str(Path(executable).resolve()) if executable else ''], env=env, cwd=home, check=True, timeout=60)


def check(ok, message):
    if not ok:
        raise AssertionError(message)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--browser', action='append', choices=('firefox', 'camoufox'), default=[])
    run(dict.fromkeys(parser.parse_args().browser))
