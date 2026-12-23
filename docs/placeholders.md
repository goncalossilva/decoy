# Placeholders

Use whole string values, not interpolation. A bare reference requires exactly one login at that origin. With multiple logins, append the item's name slug: only ASCII letters and digits form words, so `Staging Admin` becomes `STAGING_ADMIN` in tokens and `staging-admin` in aliases. Unknown, missing or ambiguous references (including slug collisions) are rejected before forwarding.

| Field | Tokens | Native aliases | Named examples |
| --- | --- | --- | --- |
| Username | `DECOY_USERNAME`, `DECOY_EMAIL` | `decoy`, `user@decoy.invalid` | `DECOY_EMAIL_STAGING_ADMIN`, `decoy-staging-admin`, `staging-admin@decoy.invalid` |
| Password | `DECOY_PASSWORD`, `DECOY_SECRET` | `Decoy123456!` | `DECOY_SECRET_STAGING_ADMIN`, `Decoy123456!staging-admin` |
| Current code | `DECOY_TOTP` | none | `DECOY_TOTP_STAGING_ADMIN` |

`user@decoy.invalid` always means the bare username. Use `user+<slug>@decoy.invalid` for an explicit name, including `user+user@decoy.invalid` for an item named `User`. The shorter `<slug>@decoy.invalid` also works for other slugs.

`DECOY_TOTP` uses `bw get totp` for the exact item. Bitwarden requires Premium for personal logins or an organization that grants TOTP. `has_totp` only indicates a stored seed. Only 6–8 digit codes are supported; Steam codes and failed lookups return 503.

Supported: Bearer tokens, Basic username/password, individual header values, UTF-8 URL-encoded form values and nested JSON string values. No URL/key substitution or universal numeric code. Intercepted traffic is HTTP/1.x; nonempty bodies must be uncompressed JSON or URL-encoded forms up to 1 MiB before and after substitution. No plain HTTP proxying, WebSocket upgrades, certificate pinning or client TLS certificates on intercepted connections. Avoid signed requests and client-side transforms of placeholders.
