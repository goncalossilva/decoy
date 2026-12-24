# Placeholders

Use whole string values, not interpolation. A bare reference requires exactly one login at that origin. With multiple logins, append the item's name slug: only ASCII letters and digits form words, so `Staging Admin` becomes `STAGING_ADMIN` in tokens and `staging-admin` in aliases. Unknown, missing or ambiguous references (including slug collisions) are rejected before forwarding.

| Field | Tokens | Native aliases | Named examples |
| --- | --- | --- | --- |
| Username | `DECOY_USERNAME`, `DECOY_EMAIL` | `decoy`, `user@decoy.invalid` | `DECOY_EMAIL_STAGING_ADMIN`, `decoy-staging-admin`, `staging-admin@decoy.invalid` |
| Password | `DECOY_PASSWORD`, `DECOY_SECRET` | `Decoy123456!` | `DECOY_SECRET_STAGING_ADMIN`, `Decoy123456!staging-admin` |
| Current code | `DECOY_TOTP` | `000000` | `DECOY_TOTP_STAGING_ADMIN` |

For numeric inputs, `000000` works when the site sends all six digits as one form value or JSON string under `otp`, `totp`, `otpCode`, `totpCode`, or `oneTimeCode` (case-insensitive, including snake_case and kebab-case). Decoy treats even a genuine `000000` in these fields as a placeholder. It does not replace JSON numbers, separate digit fields or a generic `code` field. Use the named token if several logins match.

`user@decoy.invalid` always means the bare username. Use `user+<slug>@decoy.invalid` for an explicit name, including `user+user@decoy.invalid` for an item named `User`. The shorter `<slug>@decoy.invalid` also works for other slugs.

`DECOY_TOTP` uses `bw get totp` for the exact item. Bitwarden requires Premium for personal logins or an organization that grants TOTP. `has_totp` only indicates a stored seed. Only 6–8 digit codes are supported; Steam codes and failed lookups return 503.

Supported: `Bearer` and `token` authorization (including GitHub CLI), Basic username/password, individual header values, UTF-8 URL-encoded form values and nested JSON string values. No URL/key substitution or universal numeric code. The outer CONNECT request uses HTTP/1.x. Inside intercepted TLS, Decoy negotiates HTTP/2 or HTTP/1.1 independently with the client and the origin, falling back to HTTP/1.x without ALPN. Every stream must match the CONNECT origin. HTTP/2 requests with `Expect` are rejected with 417. Nonempty bodies must be uncompressed JSON or URL-encoded forms up to 1 MiB before and after substitution. No plain HTTP proxying, WebSocket upgrades, certificate pinning or client TLS certificates on intercepted connections. Avoid signed requests and client-side transforms of placeholders.
