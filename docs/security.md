# Security model

Run Decoy as a sidecar for one trusted client or group of clients with identical permissions. The proxy has no authentication. Bind it to loopback in a shared network namespace or use a private network with only the intended clients. Do not publish it to the LAN, tailnet, or internet. Check what other processes share the namespace, including forwarding services.

The client gets permission to **use** the account, not just to fill a form. Give each trust boundary its own Decoy instance and dedicated vault account. Keep the master password, session data, API token and CA private key out of the client. Mount only the public CA certificate there.

## Destination matching

Only CONNECT destinations matching an active login's **HTTPS host and effective port** are intercepted. Paths are not security boundaries. Other destinations are TCP tunnels: the original certificate and bytes, including any placeholders, pass through unchanged. URIs marked **Never** do not authorize an origin. Other match modes never broaden the scope: no wildcard or parent-domain matching.

## Limits

The proxy can open TCP connections to destinations reachable from its network, including internal services. Restrict its network access accordingly. The separate [control API](api.md) requires a bearer token over plain HTTP. Keep it on a private transport and away from browser clients.

Decoy does not authorize individual actions or paths. Any endpoint on an authorized origin can receive credentials. Responses pass through unchanged, so a site can return a credential to the client. Decoy does not protect against a hostile client, a compromised destination, or a privileged local user.

Remove client trust in the CA when you stop using Decoy. If the private key is compromised, remove trust immediately and issue a new CA before reconnecting clients.
