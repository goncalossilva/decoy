# Credentials API

Use the separate HTTP listener directly with `Authorization: Bearer <api-token>`. The token must contain at least 32 visible ASCII characters. For example, in Bash:

```sh
printf 'Authorization: Bearer %s\n' "$(<"$DECOY_API_TOKEN_FILE")" | \
  curl -q --noproxy '*' -fsS -H @- 'http://127.0.0.1:8081/credentials?host=api.example.org'
```

- `GET /credentials` returns an array of `host` (including port), `slug`, `has_username`, `has_password`, `has_totp`. The optional `host` filter is exact, with port 443 implied.
- `POST /credentials` with `Content-Type: application/json` accepts only `{"name":"Staging Admin","uri":"https://api.example.org","username":"admin"}`. It creates a new login with a random password and returns an empty `201`. No edits, caller-supplied password or returned secret. A conflicting slug at that origin returns `409`. This stores a login; it does not register an account with the site.
