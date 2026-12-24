"""Loopback TLS negotiation, multiplexing and origin isolation. Requires Python h2."""

import http.client
import json
import socket
import ssl
from contextlib import ExitStack, closing, contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.errors import ErrorCodes
from h2.events import DataReceived, RequestReceived, ResponseReceived, StreamEnded, StreamReset
from h2.settings import SettingCodes
from hpack import NeverIndexedHeaderTuple

from clients import HOST, TIMEOUT, Origin, certificates, check, login_item, running_decoy, tls_origin
from credentials import api

H1, H2 = 'http/1.1', 'h2'
PROTOCOLS = {H1: [H1], H2: [H2, H1], None: []}
PATH = '/normal?q=%2F%FF'


def run():
    with TemporaryDirectory() as tmp, ExitStack() as stack:
        wd = Path(tmp)
        ca, leaf = certificates(wd)
        origins = {}
        for protocol, offers in PROTOCOLS.items():
            server = origins[protocol] = stack.enter_context(tls_origin(Receiver, leaf))
            server.socket.context.set_alpn_protocols(offers)
            server.authority = f'{HOST}:{server.server_port}'
            server.items = [login_item(name, server.server_port, '') for name in ('First', 'Second')]
            server.role, server.gate = 'single', None
            server.connections, server.hits = [], []
            server.waiting, server.release, server.reset = Event(), Event(), Event()

        items = [item for server in origins.values() for item in server.items]
        with running_decoy(wd, items, ca) as decoy:
            for downstream, upstream in [(H1, H1), (H1, H2), (H2, H1), (H2, H2), (None, None)]:
                pairing(decoy, origins[upstream], downstream, upstream)
            print('PASS all four ALPN pairings, no-ALPN fallback, independent streams and socket reuse')
            flow_control(decoy, origins[H2])
            security(decoy, origins[H2], origins[H1])
        print('PASS origin binding, refresh, revocation and empty proxy log')


def pairing(decoy, server, downstream, upstream):
    server.connections.clear()
    server.hits.clear()
    expected = [PATH]
    with intercepted(decoy, server, downstream) as conn:
        if downstream == H2:
            client = Streams(conn.sock, server.authority)
            if upstream == H2:
                overlap(client, server, reset=True)
                expected = ['/slow', '/reset', '/fast', PATH]
            else:
                # Both fallback sockets should be reusable in a second overlap.
                overlap(client, server)
                overlap(client, server)
                expected = ['/slow', '/fast'] * 2 + [PATH]
            client.expect(client.send(PATH), 200, PATH)
        else:
            headers, body = payload(PATH)
            headers.update(host=server.authority, connection='X-Hop')
            conn.request('POST', PATH, body, {**headers, 'X-Hop': 'DECOY_TOTP'})
            res = conn.getresponse()
            check(res.version == 11 and res.status == 200 and res.read() == PATH.encode(), 'HTTP/1 response mismatch')
    sockets = 2 if downstream == H2 and upstream == H1 else 1
    check(server.connections == [upstream] * sockets, f'{downstream} -> {upstream}: wrong ALPN or socket reuse')
    check(server.hits == expected, 'missing, reordered or replayed request')


def overlap(client, server, *, reset=False):
    server.waiting.clear()
    server.release.clear()
    slow = client.send('/slow')
    check(server.waiting.wait(TIMEOUT), 'slow request never reached origin')
    try:
        if reset:
            client.expect(client.send('/reset'), 502)
        extra = [('host', server.authority), ('cookie', 'session=one'), ('cookie', 'csrf=two')]
        client.expect(client.send('/fast', extra=extra), 200, '/fast')
    finally:
        server.release.set()
    client.expect(slow, 200, '/slow')


def flow_control(decoy, server):
    with ExitStack() as stack:
        def client(*, blocked=False):
            conn = stack.enter_context(intercepted(decoy, server, H2))
            streams = Streams(conn.sock, server.authority)
            if blocked:
                streams.h2.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: 0})
            return streams

        # Withhold DATA credit from three streams but let their sibling finish.
        server.connections.clear()
        server.reset.clear()
        first = client(blocked=True)
        large = [first.send('/large') for _ in range(3)]
        first.expect(large, 200, headers_only=True)
        sibling = first.send(PATH)
        first.h2.increment_flow_control_window(65535, stream_id=sibling)
        first.flush()
        first.expect(sibling, 200, PATH)
        check(server.connections == [H2], 'flow-control test switched sockets')

        # Eight sessions of 16 streams exhaust the real 128-request budget.
        first.expect([first.send(PATH) for _ in range(13)], 200, headers_only=True)
        for _ in range(7):
            other = client(blocked=True)
            other.expect([other.send(PATH) for _ in range(16)], 200, headers_only=True)
        probe = client()
        before = len(server.hits)
        probe.expect(probe.send(PATH), 503)
        check(len(server.hits) == before, 'over-budget request reached origin')
        first.cancel(large[0])
        check(server.reset.wait(TIMEOUT), 'downstream cancellation did not reach origin')
        probe.expect(probe.send(PATH), 200, PATH)
    print('PASS flow control, global request limit and reset recovery')


def security(decoy, server, other):
    with socket.create_connection((HOST, decoy.proxy_port), timeout=TIMEOUT) as sock:
        h2 = H2Connection()
        h2.initiate_connection()
        sock.sendall(h2.data_to_send())
        try:
            data = sock.recv(4096)
            check(not data or data.startswith(b'HTTP/1.'), 'outer listener accepted h2c')
        except ConnectionResetError:
            pass

    with closing(http.client.HTTPConnection(HOST, decoy.proxy_port, timeout=TIMEOUT)) as conn:
        conn.set_tunnel(HOST, server.server_port)
        conn.connect()
        ctx = ssl.create_default_context(cafile=decoy.ca)
        ctx.set_alpn_protocols(PROTOCOLS[H2])
        try:
            with ctx.wrap_socket(conn.sock, server_hostname='localhost'):
                raise AssertionError('mismatched SNI accepted')
        except (ssl.SSLEOFError, ConnectionResetError):
            pass

    def refresh():
        # A conflicting create forces a full refresh without changing the vault.
        api(decoy, 409, item={'uri': f'https://{other.authority}', 'name': 'First', 'username': 'fixture'})

    server.connections.clear()
    server.hits.clear()
    other.hits.clear()
    with intercepted(decoy, server, H2) as conn:
        client = Streams(conn.sock, server.authority)
        arrived, resume = server.gate = Event(), Event()
        first = client.send(PATH)
        check(arrived.wait(TIMEOUT), 'first dial did not reach TLS gate')
        try:
            second = client.send(PATH)
            client.expect(client.send('/barrier', method='TRACE'), 403)
            refresh()
        finally:
            resume.set()
        client.expect([first, second], 503)

        host = ('host', server.authority)
        for options in [dict(scheme='http'), dict(authority=other.authority), dict(authority=HOST),
                        dict(authority=f'localhost:{server.server_port}'), dict(authority='', extra=[host]),
                        dict(authority=other.authority, extra=[host]), dict(extra=[('host', other.authority)]),
                        dict(extra=[host, host])]:
            client.expect(client.send('/reject', method='GET', **options), 403)
        client.expect(client.send('', method='CONNECT'), 403)
        client.expect(client.send('/reject', trailers=True), 400)
        client.expect(client.send('/reject', method='GET', extra=[('proxy-authorization', 'unused')]), 400)
        client.expect(client.send('/%44ECOY_SECRET', method='GET'), 400)
        check(not server.hits and not other.hits, 'rejection reached an origin')
        client.expect(client.send(PATH), 200, PATH)
        check(server.connections == [H2], 'stale waiter did not reuse the first handshake')

        (decoy.workdir / 'items.json').write_text(json.dumps(other.items))
        refresh()
        client.expect(client.send(PATH), 403)
        client.expect(client.send(PATH, extra=[('expect', '100-continue')]), 417)
        check(server.hits == [PATH] and not other.hits, 'revoked request reached an origin')


@contextmanager
def intercepted(decoy, server, protocol):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.load_verify_locations(cafile=decoy.ca)
    ctx.set_alpn_protocols(PROTOCOLS[protocol])
    with closing(http.client.HTTPSConnection(HOST, decoy.proxy_port, context=ctx, timeout=TIMEOUT)) as conn:
        conn.set_tunnel(HOST, server.server_port)
        conn.connect()
        check(conn.sock.selected_alpn_protocol() == protocol, 'unexpected downstream ALPN')
        yield conn


def payload(path):
    name = 'SECOND' if path == '/fast' else 'FIRST'
    body = json.dumps([f'DECOY_USERNAME_{name}', f'DECOY_SECRET_{name}']).encode()
    return {'authorization': f'Bearer DECOY_SECRET_{name}', 'x-user': f'DECOY_USERNAME_{name}',
            'content-type': 'application/json', 'content-length': str(len(body))}, body


def events(sock, h2):
    while data := sock.recv(65536):
        for event in h2.receive_data(data):
            if isinstance(event, DataReceived):
                h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
            if isinstance(event, (RequestReceived, ResponseReceived, DataReceived, StreamEnded, StreamReset)):
                yield event
        sock.sendall(h2.data_to_send())


class Streams:
    def __init__(self, sock, authority):
        self.sock, self.authority = sock, authority
        # Let Decoy, not this client, reject conflicting Host and :authority.
        self.h2 = H2Connection(H2Configuration(header_encoding='utf-8', validate_outbound_headers=False))
        self.h2.initiate_connection()
        self.events = events(sock, self.h2)

    def flush(self):
        self.sock.sendall(self.h2.data_to_send())

    def cancel(self, stream):
        self.h2.reset_stream(stream, ErrorCodes.CANCEL)
        self.flush()

    def send(self, path, *, method='POST', scheme='https', authority=None, extra=(), trailers=False, body=None):
        stream = self.h2.get_next_available_stream_id()
        headers = [(':method', method)]
        if authority != '':
            headers.append((':authority', authority or self.authority))
        if method != 'CONNECT':
            headers.extend([(':scheme', scheme), (':path', path)])
        fields, default = payload(path) if method == 'POST' else ({'authorization': 'Bearer DECOY_SECRET_FIRST'}, b'')
        if body is None:
            body = default
        else:
            fields['content-length'] = str(len(body))
        self.h2.send_headers(stream, [*headers, *fields.items(), *extra], end_stream=not body)
        if body and 'expect' not in dict(extra):
            self.h2.send_data(stream, body, end_stream=not trailers)
        if trailers:
            self.h2.send_headers(stream, [('x-late', 'DECOY_SECRET_FIRST')], end_stream=True)
        self.flush()
        return stream

    def expect(self, stream, status, path='', *, headers_only=False):
        pending = {stream} if isinstance(stream, int) else set(stream)
        bodies = {}
        while pending:
            event = next(self.events)
            sid = event.stream_id
            check(sid in pending, 'response arrived out of order or on the wrong stream')
            if isinstance(event, ResponseReceived):
                actual = int(dict(event.headers)[':status'])
                check(actual == status, f'stream {sid}: expected {status}, got {actual}')
                bodies[sid] = bytearray()
                if headers_only:
                    pending.remove(sid)
            elif isinstance(event, DataReceived):
                bodies[sid].extend(event.data)
            elif isinstance(event, StreamEnded):
                check(bodies[sid] == path.encode(), 'incorrect response body')
                pending.remove(sid)
            else:
                raise AssertionError(f'unexpected event on stream {sid}: {type(event).__name__}')


class Receiver(Origin):
    protocol_version = 'HTTP/1.1'

    def handle(self):
        if self.server.gate:
            arrived, resume = self.server.gate
            self.server.gate = None
            arrived.set()
            check(resume.wait(TIMEOUT), 'test did not release TLS handshake')
        self.connection.do_handshake()
        protocol = self.connection.selected_alpn_protocol()
        self.server.connections.append(protocol)
        if protocol != H2:
            return super().handle()

        h2 = H2Connection(H2Configuration(client_side=False, header_encoding='utf-8'))
        h2.initiate_connection()
        self.connection.sendall(h2.data_to_send())
        slow = None
        for stream, path in self.posts(h2):
            if path == '/large':
                h2.send_headers(stream, [(':status', '200')])
                while credit := h2.local_flow_control_window(stream):
                    h2.send_data(stream, bytes(min(credit, h2.max_outbound_frame_size)))
            elif path == '/reset':
                h2.reset_stream(stream, ErrorCodes.CANCEL)
            elif path == '/slow':
                slow = stream
            else:
                self.respond(h2, stream, path)
                if path == '/fast' and slow is not None:
                    check(self.server.release.wait(TIMEOUT), 'fast stream blocked behind slow stream')
                    self.respond(h2, slow, '/slow')
                    slow = None

    def posts(self, h2):
        requests = {}
        for event in events(self.connection, h2):
            sid = event.stream_id
            if isinstance(event, RequestReceived):
                fields = dict(event.headers)
                self.server.hits.append(fields.get(':path'))
                check(fields[':method'] == 'POST' and fields[':scheme'] == 'https' and
                      fields[':authority'] == self.server.authority and 'host' not in fields,
                      'incorrect upstream pseudo-headers')
                check(all(isinstance(h, NeverIndexedHeaderTuple) for h in event.headers
                          if h[0] in ('authorization', 'x-user')), 'rewritten header was indexable')
                requests[sid] = fields, bytearray()
            elif isinstance(event, DataReceived):
                requests[sid][1].extend(event.data)
            elif isinstance(event, StreamReset):
                self.server.reset.set()
            elif isinstance(event, StreamEnded):
                fields, body = requests.pop(sid)
                self.verify(fields[':path'], fields, body)
                yield sid, fields[':path']

    def respond(self, h2, stream, path):
        h2.send_headers(stream, [(':status', '200')])
        h2.send_data(stream, path.encode(), end_stream=True)
        self.connection.sendall(h2.data_to_send())

    def do_POST(self):
        self.server.hits.append(self.path)
        check(self.request_version == 'HTTP/1.1' and self.headers.get_all('host') == [self.server.authority],
              'incorrect upstream request line or Host')
        if self.path == '/fast':
            check(self.headers.get_all('cookie') == ['session=one; csrf=two'], 'split cookies not joined in order')
        self.verify(self.path, self.headers, self.rfile.read(int(self.headers['content-length'])))
        if self.path == '/slow':
            check(self.server.release.wait(TIMEOUT), 'HTTP/1 origin did not get independent requests')
        self.reply(200, self.path.encode())

    def verify(self, path, headers, body):
        login = self.server.items[1 if path == '/fast' else 0]['login']
        check(headers['authorization'] == 'Bearer ' + login['password'] and headers['x-user'] == login['username']
              and int(headers['content-length']) == len(body) and json.loads(body) == [login['username'], login['password']]
              and 'x-hop' not in headers, 'wrong credential, framing or hop header at origin')
        if path == '/slow':
            self.server.waiting.set()


if __name__ == '__main__':
    run()
