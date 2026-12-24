"""Exercise upstream h2 admission, cancellation and upload lifetime on loopback."""

import socket
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from h2.config import H2Configuration
from h2.connection import H2Connection
from h2.events import DataReceived, RequestReceived, SettingsAcknowledged, StreamEnded, StreamReset
from h2.settings import SettingCodes, Settings

from clients import HOST, TIMEOUT, Origin, certificates, check, login_item, running_decoy, tls_origin
from credentials import api
from http2 import H2, Streams, intercepted

LARGE = b'["DECOY_SECRET_LARGE"]'


def run():
    with TemporaryDirectory() as tmp:
        wd = Path(tmp)
        ca, leaf = certificates(wd)
        with tls_origin(Limited, leaf) as server:
            server.socket.context.set_alpn_protocols([H2])
            server.socket.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 64 * 1024)
            server.authority = f'{HOST}:{server.server_port}'
            server.hits, server.resets, server.sizes = [], [], {}
            server.ready, server.release, server.reset, server.upload = Event(), Event(), Event(), Event()
            items = [login_item(name, server.server_port, '') for name in ('First', 'Large')]
            items[1]['login']['password'] = 'x' * (128 * 1024)
            with running_decoy(wd, items, ca, sync_seconds=120) as decoy, intercepted(decoy, server, H2) as conn:
                conn.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                client = Streams(conn.sock, server.authority)
                freshness(decoy, server, client)
                cancellation(decoy, server, client)
                uploads(server, client)
                write_pressure(decoy, server, client)


def refresh(decoy, server):
    api(decoy, 409, item={'uri': f'https://{server.authority}', 'name': 'First', 'username': 'fixture'})


def freshness(decoy, server, client):
    # The first SETTINGS advertises zero. Wait for its ACK before changing the snapshot.
    first = client.send('/cold')
    check(server.ready.wait(TIMEOUT), 'proxy did not acknowledge zero capacity')
    refresh(decoy, server)
    server.release.set()
    client.expect(first, 503)

    # The origin lowers its limit to one with /hold open. The next request must
    # be revalidated at admission, not merely after TLS negotiation.
    held = client.send('/hold')
    client.expect(held, 200, headers_only=True)
    stale = client.send('/stale')
    client.expect(client.send('/barrier', method='TRACE'), 403)
    refresh(decoy, server)
    client.cancel(held)
    client.expect(stale, 503)
    client.expect(client.send('/fresh'), 204)
    check(server.hits == ['/hold', '/fresh'], 'stale HEADERS reached the origin')
    print('PASS initial zero capacity and live limit reduction: stale requests refused before dispatch')


def cancel_many(decoy, client, path, **request):
    def rss():
        status = Path(f'/proc/{decoy.pid}/status')
        if status.exists():
            return next(int(line.split()[1]) for line in status.read_text().splitlines() if line.startswith('VmRSS:'))

    # Each request expands to 128 KiB. Cross the global 128-request bound,
    # checking memory after warmup. TRACE is a downstream-only barrier.
    for i in range(150):
        if i == 10:
            before = rss()
        queued = client.send(path, **request)
        client.expect(client.send('/barrier', method='TRACE'), 403)
        client.cancel(queued)
        client.expect(client.send('/barrier', method='TRACE'), 403)
    if before is not None:
        growth = rss() - before
        check(growth < 8192, f'{path}: RSS grew {growth} KiB after cancellation')


def cancellation(decoy, server, client):
    held = client.send('/hold')
    client.expect(held, 200, headers_only=True)
    cancel_many(decoy, client, '/canceled', body=LARGE)
    recovered = client.send('/recovered', body=LARGE)
    client.expect(client.send('/barrier', method='TRACE'), 403)
    client.cancel(held)
    client.expect(recovered, 204)
    check(server.hits == ['/hold', '/fresh', '/hold', '/recovered'], 'canceled HEADERS reached the origin')
    check(server.sizes['/recovered'] == 128 * 1024 + 4, 'multi-window upload truncated')
    print('PASS 150 queued cancellations, bounded memory and multi-window recovery')


def uploads(server, client):
    client.expect(client.send('/pause'), 204)
    for path, credit in [('/empty', 0), ('/partial', 5), ('/abort', 0)]:
        server.release.clear()
        server.reset.clear()
        stream = client.send(path)
        if path == '/abort':
            check(server.upload.wait(TIMEOUT), 'upload not admitted')
            client.cancel(stream)
            client.expect(client.send('/barrier', method='TRACE'), 403)
        else:
            client.expect(stream, 413, 'error' if credit else '')
        # Only grant more credit after downstream completion or cancellation.
        server.release.set()
        check(server.reset.wait(TIMEOUT), 'unfinished upload was not reset')
        check(server.resets[-1] == path and server.sizes[path] == credit, 'upload continued after termination')
    client.expect(client.send('/done', method='GET'), 204)
    print('PASS zero-credit and partial uploads stop on final response or cancellation')


def write_pressure(decoy, server, client):
    # Fill the TCP send buffer while the origin advertises plenty of streams.
    # Requests already on the wire cannot be recalled. The two sent after the
    # writer stalls must never appear, even once the peer resumes reading.
    server.release.clear()
    client.expect(client.send('/block', method='GET'), 204)
    try:
        cancel_many(decoy, client, '/pressure', method='GET', extra=[('x-large', 'DECOY_SECRET_LARGE')])
        withdrawn = client.send('/withdrawn', method='GET')
        client.expect(client.send('/barrier', method='TRACE'), 403)
        client.cancel(withdrawn)
        stale = client.send('/expired', method='GET')
        client.expect(client.send('/barrier', method='TRACE'), 403)
        refresh(decoy, server)
    finally:
        server.release.set()
    client.expect(stale, 503)
    client.expect(client.send('/drained', method='GET'), 204)
    check('/withdrawn' not in server.hits and '/expired' not in server.hits, 'queued HEADERS escaped after drain')
    print('PASS blocked TLS writer: bounded memory, cancellation and credential revalidation')


class Limited(Origin):
    def handle(self):
        self.connection.do_handshake()
        h2 = H2Connection(H2Configuration(client_side=False, header_encoding='utf-8'))
        h2.local_settings = Settings(client=False, initial_values={SettingCodes.MAX_CONCURRENT_STREAMS: 0})
        h2.initiate_connection()
        self.connection.sendall(h2.data_to_send())
        server = self.server
        paths = {}
        while data := self.connection.recv(65536):
            for event in h2.receive_data(data):
                if isinstance(event, SettingsAcknowledged) and not server.ready.is_set():
                    server.ready.set()
                    check(server.release.wait(TIMEOUT), 'settings gate not released')
                    h2.update_settings({SettingCodes.MAX_CONCURRENT_STREAMS: 2})
                elif isinstance(event, RequestReceived):
                    sid = event.stream_id
                    path = paths[sid] = dict(event.headers)[':path']
                    server.hits.append(path)
                    server.sizes[path] = 0
                    if path in ('/empty', '/abort'):
                        self.finish_upload(h2, sid, path)
                    elif path == '/partial':
                        h2.increment_flow_control_window(5, stream_id=sid)
                elif isinstance(event, DataReceived):
                    path = paths[event.stream_id]
                    server.sizes[path] += len(event.data)
                    if path == '/partial' and server.sizes[path] == 5:
                        self.finish_upload(h2, event.stream_id, path)
                    else:
                        h2.acknowledge_received_data(event.flow_controlled_length, event.stream_id)
                elif isinstance(event, StreamReset):
                    server.resets.append(paths[event.stream_id])
                    server.reset.set()
                elif isinstance(event, StreamEnded):
                    path = paths[event.stream_id]
                    if path == '/pressure':
                        continue  # The client resets these streams.
                    if path == '/hold':
                        h2.update_settings({SettingCodes.MAX_CONCURRENT_STREAMS: 1})
                        h2.send_headers(event.stream_id, [(':status', '200')])
                    else:
                        if path == '/pause':
                            h2.update_settings({SettingCodes.INITIAL_WINDOW_SIZE: 0})
                        if path == '/block':
                            h2.update_settings({SettingCodes.MAX_CONCURRENT_STREAMS: 100,
                                                SettingCodes.MAX_HEADER_LIST_SIZE: 256 * 1024})
                        h2.send_headers(event.stream_id, [(':status', '204')], end_stream=True)
                        if path == '/block':
                            self.connection.sendall(h2.data_to_send())
                            check(server.release.wait(TIMEOUT), 'write pressure gate not released')
            self.connection.sendall(h2.data_to_send())

    def finish_upload(self, h2, sid, path):
        if path == '/abort':
            self.server.upload.set()
        else:
            h2.send_headers(sid, [(':status', '413')], end_stream=path == '/empty')
            if path == '/partial':
                h2.send_data(sid, b'error', end_stream=True)
            self.connection.sendall(h2.data_to_send())
        check(self.server.release.wait(TIMEOUT), 'upload gate not released')
        h2.increment_flow_control_window(65535, stream_id=sid)


if __name__ == '__main__':
    run()
