# Decoy

Decoy lets AI agents use your credentials without putting them in prompts, scripts, or configuration files.

![The agent sends DECOY_SECRET. Decoy replaces it with the API token for the destination.](.github/assets/decoy.svg)

Decoy is a self-hosted HTTPS proxy. It looks up the destination in your password manager and replaces placeholders just before forwarding the request. For now, it supports Bitwarden and Vaultwarden.

## Getting started

1. [Connect a dedicated account](docs/installation.md) and run `docker compose up -d --build`.
2. [Configure your client](docs/clients.md) to use Decoy and trust its certificate.
3. Add a login with `https://api.github.com` as the URI and your GitHub token as the password.

```sh
curl -H 'Authorization: Bearer DECOY_SECRET' https://api.github.com/user
```

Rotate the token in your password manager. The command stays the same.

## Placeholders

| Field | Placeholder |
| --- | --- |
| Username | `DECOY_USERNAME` |
| Email | `DECOY_EMAIL` |
| Password | `DECOY_PASSWORD` |
| API key | `DECOY_SECRET` |
| Verification code | `DECOY_TOTP` |

Multiple accounts? Append the entry’s name: `Staging Admin` becomes `DECOY_PASSWORD_STAGING_ADMIN`.

## Alternatives

Most tools help applications retrieve secrets. Decoy lets applications use them without retrieving them.

### Why a proxy?

Because secrets stay out of the application's environment, process and browser.

| Approach | Where the secret becomes available |
| --- | --- |
| Environment variables | Application environment |
| Secret managers (`op run`, `bw`) | Application process |
| Browser autofill | Web page |
| **Credential proxies** | **Outgoing request** |

### Why this proxy?

Because your password manager is already the configuration.

| Proxy | How credentials are managed |
| --- | --- |
| [Tokenizer](https://github.com/superfly/tokenizer) | Encrypted tokens with injection instructions |
| [TAP](https://github.com/holonym-foundation/tap-oss) | Connectors and approval policies |
| [Clef](https://github.com/clef-sh/proxy) | Service definitions and authentication schemes |
| [fnox](https://fnox.jdx.dev/guide/proxy) | Secret references and explicit destination rules |
| **Decoy** | **Existing password manager entries and their URLs** |

Decoy is self-hosted and works across browsers, command-line tools and scripts. No SDK or agent-specific integration required.

Keep Decoy private. Anyone who can reach the proxy can use its credentials.

[Browser fields and named entries](docs/placeholders.md) · [API](docs/api.md) · [Security](docs/security.md)
