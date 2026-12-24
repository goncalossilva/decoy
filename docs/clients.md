# Clients

Set `HTTPS_PROXY=http://127.0.0.1:8080` in the client’s environment. Use the sidecar’s private address instead if it does not share the client’s loopback interface. Make sure `NO_PROXY` does not exclude the intended destination.

For clients that replace their default roots, create a bundle containing both the usual public roots and Decoy’s `ca.pem`. For example, on Debian:

```sh
cat /etc/ssl/certs/ca-certificates.crt ca.pem > client-ca.pem
export HTTPS_PROXY=http://127.0.0.1:8080
export CURL_CA_BUNDLE="$PWD/client-ca.pem"
export REQUESTS_CA_BUNDLE="$PWD/client-ca.pem"
export SSL_CERT_FILE="$PWD/client-ca.pem"
export NODE_USE_ENV_PROXY=1
export NODE_EXTRA_CA_CERTS="$PWD/ca.pem"
```

## Container settings

Set only the variables your clients need. The table assumes `HTTPS_PROXY` and a Linux container. **Bundle** means the combined file above. **CA** means Decoy’s public `ca.pem`.

| Client | Additional environment settings |
| --- | --- |
| curl | `CURL_CA_BUNDLE` → bundle |
| Git | `GIT_SSL_CAINFO` → bundle |
| Python Requests | `REQUESTS_CA_BUNDLE` → bundle |
| Python urllib, HTTPX, pip, uv | `SSL_CERT_FILE` → bundle |
| Bun, .NET, pnpm, Rust reqwest | `SSL_CERT_FILE` → bundle |
| Go net/http, GitHub CLI | `SSL_CERT_FILE` → bundle. Go bypasses loopback destinations. |
| Node fetch, Axios, Undici, node-fetch | `NODE_USE_ENV_PROXY=1` and `NODE_EXTRA_CA_CERTS` → CA on recent Node versions |
| npm | `NODE_EXTRA_CA_CERTS` → CA |
| Deno | `DENO_CERT` → CA. The script still needs network permission. |
| Yarn 4 | `YARN_HTTPS_PROXY` → proxy URL and `YARN_HTTPS_CA_FILE_PATH` → bundle |

For Java, Gradle and JVM OkHttp, mount a Java trust store containing the normal roots and Decoy’s public CA. Pass JVM properties through the container environment:

```yaml
environment:
  JAVA_TOOL_OPTIONS: >-
    -Dhttps.proxyHost=127.0.0.1 -Dhttps.proxyPort=8080
    -Djavax.net.ssl.trustStore=/etc/decoy/cacerts
```

This assumes a trust store readable without a password. Preserve existing JVM options. The JVM has its own bypass list (`http.nonProxyHosts`).

## When environment variables aren’t enough

- **aiohttp:** create `ClientSession(trust_env=True)`.
- **urllib3:** use `ProxyManager` with the proxy URL instead of `PoolManager`.
- **Ruby Net::HTTP:** local destinations bypassed the proxy in testing. Passing the proxy host and port to `Net::HTTP.new` worked. This does not establish whether remote destinations need the override.

These are client defaults, not guarantees. A custom transport, certificate pinning or an explicit proxy setting can override them.

## Firefox and Camoufox

Use a separate browser profile. Configure its HTTPS proxy and import `ca.pem` into the profile’s certificate authorities for websites. Do not disable TLS verification. Browser validation runs before the proxy sees a request; use [native aliases](placeholders.md) for constrained fields.
