# Decoy

Decoy is an explicit HTTPS proxy for credentials you own. A client submits placeholders; Decoy replaces them on the verified TLS connection to the matching origin. For example, with a login URI of `https://api.example.org/login`:

```sh
curl -q --proxy http://127.0.0.1:8080 --cacert .decoy/ca.pem \
  -H 'Authorization: Bearer DECOY_SECRET' https://api.example.org/me
```

Only CONNECT destinations matching an active login's **HTTPS host and effective port** are intercepted. Paths are not security boundaries. Other destinations are TCP tunnels: the original certificate and bytes, including any placeholders, pass through unchanged. URIs marked **Never** do not authorize an origin. Other match modes never broaden the scope: no wildcard or parent-domain matching.

**Use a dedicated account and an isolated client.** Anyone with proxy access can use its logins and reach any TCP destination reachable from Decoy, including private and loopback services. Any endpoint on an authorized origin may receive credentials. Responses are not scrubbed: a server can reflect credentials. This is not a security boundary against a hostile client, site or local user. Keep both listeners on a private transport: the proxy has no authentication and the control listener uses plain HTTP. Trust only `ca.pem` in the intended client/profile, never distribute `ca.key`, and remove that trust when done.

## Run

On Unix, install stable Rust, a C/C++ toolchain, CMake and the official Bitwarden `bw` CLI (tested with OSS 2026.11.2). Use regular files with mode 0600 (or 0640 for a trusted group) in a private directory outside the checkout: the dedicated account's personal API client ID and secret, master password, and a random Decoy API token. Use non-sensitive item names: their slugs are metadata. Give the account access **only** to logins intended for this proxy.

```sh
umask 077
export DECOY_SECRETS_DIR="$HOME/.config/decoy"
mkdir -p "$DECOY_SECRETS_DIR"
# Provision client-id, client-secret and password here. Generate api-token once:
openssl rand -hex 32 > "$DECOY_SECRETS_DIR/api-token"
export DECOY_BW_CLIENTID_FILE="$DECOY_SECRETS_DIR/client-id"
export DECOY_BW_CLIENTSECRET_FILE="$DECOY_SECRETS_DIR/client-secret"
export DECOY_BW_PASSWORD_FILE="$DECOY_SECRETS_DIR/password"
export DECOY_API_TOKEN_FILE="$DECOY_SECRETS_DIR/api-token"
# Set DECOY_BW_SERVER for a different region or your own HTTPS server.
cargo run --release --locked
```

- The default is Bitwarden US (`https://vault.bitwarden.com`). For servers accepting email/password without further prompts, set `DECOY_BW_EMAIL_FILE` **instead of** the two client files. `bw` uses a fresh private data directory per process, not your personal CLI login. Its session and API keys travel via child environment, the password via `--passwordfile`, and item payloads via stdin. Run under a dedicated OS identity. A crash can leave private `bw-*` directories in the state directory; remove them while stopped.
- `DECOY_PROXY_ADDR` and `DECOY_API_ADDR` default to `127.0.0.1:8080` and `127.0.0.1:8081`. `DECOY_STATE_DIR` defaults to `.decoy` (0700). Persist it across restarts. On first run Decoy generates a CA and issues short-lived DNS or IP certificates as needed. For private roots, `NODE_EXTRA_CA_CERTS` extends `bw` trust and `DECOY_UPSTREAM_CA` **replaces** the proxy's public upstream roots with a PEM bundle. Use a regular bundle file that is not group- or world-writable.
- The first request after `DECOY_SYNC_SECONDS` (default 30, range 1–300) waits for a forced sync and full replacement, including on existing intercepted connections. Set this longer than a full CLI sync and list. Each CLI command has a separate 30-second limit; listings are capped at 16 MiB. Rotations and revocations can take up to the sync interval to be seen. A failed refresh blocks requests and new CONNECTs and delays the next attempt by two seconds; there is no stale fallback. Restart after changing provider credentials. Existing opaque tunnels stay opaque.

**Docker (Linux amd64):** `docker compose up --build` uses the same `DECOY_SECRETS_DIR` filenames and optional `DECOY_BW_SERVER`. Compose mounts the four files individually. On Linux, grant container UID 10001 read access (for example, owner 10001 and mode 0600 on dedicated copies), not world read. The image verifies the pinned official OSS CLI archive's SHA-256. Compose binds both ports on host loopback and persists state in a named volume. Copy out just the public certificate with `docker compose cp decoy:/var/lib/decoy/state/ca.pem ./ca.pem`.

## References

Use whole string values, not interpolation. A bare reference requires exactly one login at that origin. With multiple logins, append the item's name slug: only ASCII letters and digits form words, so `Staging Admin` becomes `STAGING_ADMIN` in tokens and `staging-admin` in aliases. Unknown, missing or ambiguous references (including slug collisions) are rejected before forwarding.

| Field | Tokens | Native aliases | Named examples |
| --- | --- | --- | --- |
| Username | `DECOY_USERNAME`, `DECOY_EMAIL` | `decoy`, `user@decoy.invalid` | `DECOY_EMAIL_STAGING_ADMIN`, `decoy-staging-admin`, `staging-admin@decoy.invalid` |
| Password | `DECOY_PASSWORD`, `DECOY_SECRET` | `Decoy123456!` | `DECOY_SECRET_STAGING_ADMIN`, `Decoy123456!staging-admin` |
| Current code | `DECOY_TOTP` | none | `DECOY_TOTP_STAGING_ADMIN` |

`user@decoy.invalid` always means the bare username. Use `user+<slug>@decoy.invalid` for an explicit name, including `user+user@decoy.invalid` for an item named `User`. The shorter `<slug>@decoy.invalid` also works for other slugs.

`DECOY_TOTP` uses `bw get totp` for the exact item. Bitwarden requires Premium for personal logins or an organization that grants TOTP. `has_totp` only indicates a stored seed. Only 6–8 digit codes are supported; Steam codes and failed lookups return 503.

Supported: Bearer tokens, Basic username/password, individual header values, UTF-8 URL-encoded form values and nested JSON string values. No URL/key substitution or universal numeric code. Intercepted traffic is HTTP/1.x; nonempty bodies must be uncompressed JSON or URL-encoded forms up to 1 MiB before and after substitution. No plain HTTP proxying, WebSocket upgrades, certificate pinning or client TLS certificates on intercepted connections. Avoid signed requests and client-side transforms of placeholders.

## Control API

Use the separate HTTP listener directly with `Authorization: Bearer <api-token>`. The token must contain at least 32 visible ASCII characters. For example, in Bash:

```sh
printf 'Authorization: Bearer %s\n' "$(<"$DECOY_API_TOKEN_FILE")" | \
  curl -q --noproxy '*' -fsS -H @- 'http://127.0.0.1:8081/credentials?host=api.example.org'
```

- `GET /credentials` returns an array of `host` (including port), `slug`, `has_username`, `has_password`, `has_totp`. The optional `host` filter is exact, with port 443 implied.
- `POST /credentials` with `Content-Type: application/json` accepts only `{"name":"Staging Admin","uri":"https://api.example.org","username":"admin"}`. It creates a new login with a random password and returns an empty `201`. No edits, caller-supplied password or returned secret. A conflicting slug at that origin returns `409`. This stores a login; it does not register an account with the site.

## Verify

`cargo test --locked`, then `cargo build --locked && python3 tests/clients.py && python3 tests/credentials.py`. Tests use disposable loopback TLS servers, a process fixture in place of `bw`, OpenSSL 3, curl, Python 3 and Node 24.5+ with `--use-env-proxy`. See `tests/clients.py` for optional Firefox and Camoufox runs. CI also builds the image without publishing it.
