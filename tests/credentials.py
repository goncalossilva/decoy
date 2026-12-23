"""Exercise the control API and changes to a disposable vault on a live TLS connection."""

import http.client
import json
import re
import secrets
import ssl
import time
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import parse_qsl

from clients import (HOST, TIMEOUT, Origin, certificates, check, login_item,
                     request, running_decoy, tls_origin)

SYNC_SECONDS = 2
COOLDOWN_SECONDS = 2
REFRESH_LOG = (b'vault refresh failed: bw sync failed\n'
               b'vault refresh failed: bw sync exceeded DECOY_SYNC_SECONDS\n')


def api(decoy, expected, *, query='', item=None, token=None):
    headers = {'Content-Type': 'application/json; charset=utf-8'}
    token = decoy.token if token is None else token
    if token:
        headers['Authorization'] = 'Bearer ' + token
    with closing(http.client.HTTPConnection(HOST, decoy.api_port, timeout=TIMEOUT)) as conn:
        conn.request('POST' if item is not None else 'GET', '/credentials' + query,
                     json.dumps(item) if item is not None else None, headers)
        res = conn.getresponse()
        check(res.status == expected, f'API: expected {expected}, got {res.status}')
        data = res.read()
        if expected == 200:
            return json.loads(data)
        check(not data, 'unexpected API payload')


class Receiver(Origin):
    protocol_version = 'HTTP/1.1'

    def do_POST(self):
        self.server.hits.append(self.path)
        body = self.rfile.read(int(self.headers['Content-Length']))
        if self.path == '/otp':
            ok = self.headers.get('X-Code') == '000000' and parse_qsl(body.decode()) == [
                ('totp', self.server.code), ('zip', '000000'), ('otp', '1000000')]
            self.reply(204 if ok else 422)
            return
        data = json.loads(body)
        login = self.server.login
        expected = [login['username'], login['password'], self.server.code, self.server.code,
                    {'otp': self.server.code, 'code': '000000', 'totp': ['000000'], 'otpCode': 0},
                    '000000', '012345', 10**32 + 1, 'café', None]
        ok = self.headers.get_content_charset() == 'utf-8' and data == {'nested': expected}
        self.reply(204 if ok else 422)


def exercise_api(d, host):
    path = d.workdir / 'items.json'
    existing = json.loads(path.read_text())
    item = {'uri': f'https://{host}/login', 'username': secrets.token_hex(12), 'name': 'QA - User'}
    wrong_token = ('1' if d.token[0] == '0' else '0') + d.token[1:]
    api(d, 401, token='')
    api(d, 401, item=item, token='')
    api(d, 401, token=wrong_token)
    api(d, 400, item={**item, 'password': 'not permitted'})
    api(d, 400, item={**item, 'uri': 'http://' + host})
    api(d, 400, item={**item, 'uri': 'https://host.123'})
    api(d, 400, query='?host=host.123')
    api(d, 400, query='?host=one.invalid&host=two.invalid')
    api(d, 400, query='?other=one.invalid')
    api(d, 201, item=item)
    meta = dict(host=host, slug='qa-user', has_username=True, has_password=True, has_totp=False)
    empty = dict(host='empty.invalid:443', slug='empty', has_username=False, has_password=False, has_totp=False)
    check(api(d, 200) == [meta, empty], 'incorrect metadata immediately after create')
    check(api(d, 200, query='?host=' + host.replace(':', '%3A')) == [meta], 'host and port filter')
    check(api(d, 200, query='?host=EMPTY.Invalid') == [empty], 'host filter with implied port')
    check(api(d, 200, query='?host=other.invalid') == [], 'unmatched host filter')
    created, = json.loads(path.read_text())[len(existing):]
    api(d, 409, item={**item, 'name': 'QA User'})
    check(json.loads(path.read_text()) == [*existing, created], 'API changed existing item')
    other = {**item, 'name': 'Other', 'username': secrets.token_hex(12)}
    api(d, 201, item=other)
    second, = json.loads(path.read_text())[len(existing) + 1:]
    for record, submitted in ((created, item), (second, other)):
        login = record['login']
        check(login['username'] == submitted['username'] and re.fullmatch(r'[A-Za-z0-9_-]{32}', login['password']),
              'invalid new item')
    check(created['login']['password'] != second['login']['password'], 'generated passwords were reused')
    print('PASS authenticated create-only API, generated passwords, metadata and filters')
    return created, second


def exercise(d, server):
    host = f'{HOST}:{server.server_port}'
    path = d.workdir / 'items.json'
    appdata, = (d.workdir / 'state').glob('bw-*')
    created, second = exercise_api(d, host)
    login = server.login = created['login']
    # Replace the snapshot while upstream TLS is in progress. A duplicate
    # create forces a refresh but does not change the stored login.
    def refresh_during_tls(*_):
        api(d, 409, item={'uri': f'https://{host}', 'username': login['username'], 'name': created['name']})

    server.socket.context.set_servername_callback(refresh_during_tls)
    request(d, server.server_port, '/header', headers={'X-Api-Key': 'DECOY_SECRET_QA_USER'}, expect=503)
    server.socket.context.set_servername_callback(None)
    check(not server.hits, 'superseded credential was sent after TLS negotiation')
    ctx = ssl.create_default_context(cafile=d.ca)
    with closing(http.client.HTTPSConnection(HOST, d.proxy_port, context=ctx, timeout=TIMEOUT)) as conn:
        conn.set_tunnel(HOST, server.server_port)
        conn.connect()
        peer = conn.sock

        def send(status, value='DECOY_SECRET', *, body=None):
            before = len(server.hits)
            check(conn.sock is peer, 'lost the original intercepted connection')
            if body is None:
                conn.request('GET', '/header', headers={'Host': host, 'X-Api-Key': value})
            else:
                conn.request('POST', '/nested', body, {'Host': host, 'Content-Type': 'application/json; charset=utf-8'})
            res = conn.getresponse()
            check(res.status == status, f'expected {status}, got {res.status}')
            res.read()
            check(len(server.hits) == before + (status == 204), 'unexpected origin request')

        def update(*items):
            path.write_text(json.dumps(items))
            time.sleep(SYNC_SECONDS)  # age out the last snapshot

        send(204, 'DECOY_SECRET_QA_USER')
        server.login = second['login']
        send(204, 'DECOY_SECRET_OTHER')
        server.login = login
        login['password'] = secrets.token_hex(10) + ':"\\ +&%=?#'
        login['totp'] = 'JBSWY3DPEHPK3PXP'
        login['uris'].append({'uri': f'https://{host}/other'})
        server.code = str(100_000 + secrets.randbelow(900_000))
        code_file = d.workdir / 'totp-code'
        code_file.write_text(server.code)
        update(created)
        send(204, 'Decoy123456!qa-user')
        body = json.dumps({
            'nested': ['decoy-qa-user', 'DECOY_SECRET_QA_USER', 'DECOY_TOTP_QA_USER', 'DECOY_TOTP',
                       {'otp': '000000', 'code': '000000', 'totp': ['000000'], 'otpCode': 0},
                       '000000', '012345', 10**32 + 1, 'café', None]
        }, ensure_ascii=False).encode()
        send(204, body=body)
        lookups = appdata / 'totp-ids'
        check(lookups.read_text().splitlines() == [created['id']], 'TOTP did not use the exact item ID')
        code_file.write_text('W7M9Q')  # Steam codes are not numeric TOTP.
        send(503, body=body)
        check(lookups.read_text().splitlines() == [created['id']] * 2, 'invalid code test did not call bw')

        def otp_form(value):
            request(d, server.server_port, '/otp', form=True, headers={'X-Code': '000000'},
                    data={'totp': value, 'zip': '000000', 'otp': '1000000'})

        code_file.write_text(server.code)
        otp_form('000000')
        update({**created, 'login': {**login, 'password': 'invalid\r\nheader'}}, second)
        send(400, 'DECOY_SECRET_QA_USER')
        send(409, body=b'{"otp":"000000"}')
        otp_form('DECOY_TOTP_QA_USER')
        check(lookups.read_text().splitlines() == [created['id']] * 4, 'unexpected TOTP lookup')
        update(created, login_item('QA / User', server.server_port, ''))
        send(409, 'DECOY_USERNAME_QA_USER')
        send(409, 'qa-user@decoy.invalid')
        update(created)
        exercise_cooldown(d, host, appdata, send)
        update({**created, 'deletedDate': 'removed'})
        send(403)
        check(api(d, 200) == [], 'deleted item still visible')
    print('PASS rotation, named aliases, TOTP, collision, stale sync, recovery and revocation on keep-alive')


def exercise_cooldown(d, host, appdata, send):
    def syncs():
        return (appdata / 'sync-attempts').read_bytes().count(b'\n')

    def check_closed(attempts):
        for _ in range(2):
            with closing(http.client.HTTPConnection(HOST, d.proxy_port, timeout=TIMEOUT)) as conn:
                conn.request('CONNECT', host, headers={'Host': host})
                check(conn.getresponse().status == 503, 'new CONNECT did not fail closed')
            api(d, 503)
            send(503)
        check(syncs() == attempts, 'repeated forced sync during cooldown')

    offline = d.workdir / 'offline'
    offline.touch()
    before = syncs()
    send(503)
    check(syncs() == before + 1, 'offline refresh did not attempt one forced sync')
    check_closed(before + 1)
    offline.unlink()
    slow = d.workdir / 'slow'
    slow.touch()
    time.sleep(COOLDOWN_SECONDS)
    send(503)
    slow.unlink()
    check(syncs() == before + 2, 'slow refresh did not attempt one forced sync')
    check_closed(before + 2)
    time.sleep(COOLDOWN_SECONDS)
    send(204)
    check(syncs() == before + 3, 'recovery did not attempt one forced sync')


def run():
    with TemporaryDirectory() as tmp:
        wd = Path(tmp)
        ca, leaf = certificates(wd)
        with tls_origin(Receiver, leaf) as server:
            server.role, server.hits = 'single', []
            archived = {**login_item('Archived', server.server_port, ''), 'archivedDate': '2025-01-01T00:00:00Z'}
            note = {'id': '00000000-0000-0000-0000-000000000001', 'type': 2, 'name': 'Note'}
            empty = login_item('Empty', server.server_port, '')
            empty['login'].update(uris=[{'uri': 'https://empty.invalid/login'}], username='', password='', totp=' ')
            with running_decoy(wd, [archived, note, empty], ca, sync_seconds=SYNC_SECONDS, expected_log=REFRESH_LOG) as d:
                exercise(d, server)
                root = d.ca.read_bytes()
        check(not list((wd / 'state').glob('bw-*')), 'bw appdata not removed')
        check((wd / 'state/ca.key').stat().st_mode & 0o077 == 0, 'unsafe CA key permissions')
        (wd / 'state/ca.pem').unlink()
        with running_decoy(wd, [], ca, email=True) as d:
            check(d.ca.read_bytes() == root, 'CA changed when recovering the missing certificate')
        check(not list((wd / 'state').glob('bw-*')), 'email login appdata not removed')
        print('PASS CA certificate recovery and isolated CLI cleanup with both login modes')


if __name__ == '__main__':
    run()
