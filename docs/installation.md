# Installation

Use a dedicated account with access only to the logins this client needs. Read the [security model](security.md) before exposing either listener.

## Docker Compose (Linux amd64)

From the repository root, prepare a private directory outside the checkout:

```sh
umask 077
export DECOY_SECRETS_DIR="$HOME/.config/decoy"
mkdir -p "$DECOY_SECRETS_DIR"
openssl rand -hex 32 > "$DECOY_SECRETS_DIR/api-token"
```

Save the dedicated account’s [personal API key](https://bitwarden.com/help/personal-api-key/) in two files, `client-id` and `client-secret`. Save its master password in `password`. Each file contains just the value. Keep the four files private and readable by container UID 10001 (for example, dedicated copies owned by 10001 with mode 0600). Compose mounts them individually.

The default is Bitwarden US. Set `DECOY_BW_SERVER` to your server’s HTTPS URL for Vaultwarden or another Bitwarden region.

```sh
docker compose up -d --build
docker compose cp decoy:/var/lib/decoy/state/ca.pem ./ca.pem
```

Wait for startup before copying the certificate. Compose binds both ports to host loopback and persists the CA in a named volume. [Configure your client](clients.md) with `ca.pem` only.

### Automatic CA export (optional)

To skip the copy, set `DECOY_PUBLIC_DIR=/etc/decoy` on Decoy. Mount a separate volume there, writable by Decoy (UID 10001, directory mode 0755) and **read-only** in clients. Never share the state volume.

Before listening, Decoy atomically replaces each changed file (0644). Use `ca.pem` to extend client trust or `bundle.pem` (public roots plus Decoy CA) to replace it. Export errors stop startup.

`DECOY_PUBLIC_ROOTS` overrides Debian’s `/etc/ssl/certs/ca-certificates.crt`. Use a trusted PEM bundle that isn’t group- or world-writable. Restart Decoy to refresh the files.

## From source

On Unix, install Rust via rustup, a C/C++ toolchain, CMake and the official Bitwarden `bw` CLI (tested with OSS 2026.11.2). Use regular files with mode 0600 (or 0640 for a trusted group) in a private directory outside the checkout: the dedicated account's personal API client ID and secret, master password, and a random Decoy API token. Use non-sensitive item names: their slugs are metadata. Give the account access **only** to logins intended for this proxy.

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

## Configuration

- The default is Bitwarden US (`https://vault.bitwarden.com`). For servers accepting email/password without further prompts, set `DECOY_BW_EMAIL_FILE` **instead of** the two client files. `bw` uses a fresh private data directory per process, not your personal CLI login. Its session and API keys travel via child environment, the password via `--passwordfile`, and item payloads via stdin. Run under a dedicated OS identity. A crash can leave private `bw-*` directories in the state directory; remove them while stopped.
- `DECOY_PROXY_ADDR` and `DECOY_API_ADDR` default to `127.0.0.1:8080` and `127.0.0.1:8081`. `DECOY_STATE_DIR` defaults to `.decoy` (0700). Persist it across restarts. On first run Decoy generates a CA and issues short-lived DNS or IP certificates as needed. For private roots, `NODE_EXTRA_CA_CERTS` extends `bw` trust and `DECOY_UPSTREAM_CA` **replaces** the proxy's public upstream roots with a PEM bundle. Use a regular bundle file that is not group- or world-writable.
- The first request after `DECOY_SYNC_SECONDS` (default 30, range 1–300) waits for a forced sync and full replacement, including on existing intercepted connections. Set this longer than a full CLI sync and list. Each CLI command has a separate 30-second limit; listings are capped at 16 MiB. Rotations and revocations can take up to the sync interval to be seen. A failed refresh blocks requests and new CONNECTs and delays the next attempt by two seconds; there is no stale fallback. Restart after changing provider credentials. Existing opaque tunnels stay opaque.

## Development

Run `cargo test --locked`, then `cargo build --locked && python3 tests/clients.py && python3 tests/credentials.py && python3 tests/http2.py && python3 tests/http2_stress.py`. The HTTP/2 tests require Python’s `h2` package (`python3 -m pip install 'h2>=4.2,<5'` in a virtual environment). The stress suite also checks memory growth on Linux using `/proc`. Tests use disposable loopback TLS servers, a process fixture in place of `bw`, OpenSSL 3, curl, Python 3 and Node 24.5+ with `--use-env-proxy`. See `tests/clients.py` for optional Firefox and Camoufox runs. CI also builds the image without publishing it.
