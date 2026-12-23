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

curl uses `CURL_CA_BUNDLE`, Python Requests uses `REQUESTS_CA_BUNDLE`, and Python urllib uses `SSL_CERT_FILE`. Node fetch needs both `NODE_` variables on a version with environment proxy support. These clients need no per-request proxy flags with this setup.

## Firefox and Camoufox

Use a separate browser profile. Configure its HTTPS proxy and import `ca.pem` into the profile’s certificate authorities for websites. Do not disable TLS verification. Browser validation runs before the proxy sees a request; use [native aliases](placeholders.md) for constrained fields.
