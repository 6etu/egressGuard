# Threat Model — EgressGuard v0.1

## Who is the attacker
Code running inside the sandbox: an AI agent, an MCP server, or untrusted
code the agent executes. The attacker controls the process, its environment,
and the bytes it sends. It does **not** control the proxy, the policy
document, the vault, or the host network.

## What EgressGuard promises
- **Deny-by-default**: nothing leaves the proxy before an explicit `allow`
  verdict (CONNECT + MITM, per-agent policy on domains, ports, methods).
- **No credential leak by substitution**: the sandbox only holds
  `EGRESS_PHC_<id>` placeholders; the real secret is substituted at egress
  for one exact binding (agent + host + path + method). Off-binding = 403,
  no substitution.
- **Anti-SSRF**: literal IPs refused; private/loopback/link-local/CGNAT/
  mapped-IPv6 ranges filtered; redirects not followed; each hop re-checked.
- **Audit without secrets**: the audit/CSV logs the path (never the query
  string, only its SHA-256) and a body hash; never a secret or placeholder.
- **Fail-closed**: any technical failure (cert, handshake, body, provider,
  upstream) blocks the request.

## What EgressGuard does NOT promise (v0.1)
- **Not audited** by a third party. Not for production.
- **No response-body DLP / redaction**: an upstream that echoes the secret
  back in its response breaks the write-only model.
- **Spoofable sandbox token (v0.2)**: `X-EgressGuard-Agent` can be forged by
  code inside the sandbox. The real boundary is the network (`internal: true`),
  not the token. **Implemented in v0.3 by mutual TLS (proven in CI: compose +
  integration tests)** (see below): the token alone is no longer sufficient.
- **No QUIC / HTTP/2 upstream**: HTTP/1.1 forced; `close_notify` always sent.
- **In-memory audit**: 500 requests / 200 alerts, lost on restart.
- **Single-node**, Compose >= 2.33.

## Mutual TLS per sandbox (v0.3, proven in CI: compose + integration tests) and certificate rotation
When `mtls.required` is true the proxy mints a short-lived client certificate
per agent at boot, signed by the internal EgressGuard CA (CN = agent name
verbatim, clientAuth EKU), and publishes it under a per-agent sub-directory of
the CA volume (`<dir>/<agent>/cert.pem` 0644, `<dir>/<agent>/key.pem` 0640). At
CONNECT the proxy still resolves the agent from the token for the initial
fail-closed routing decision, then during the TLS handshake it **requires** a
client certificate that chains to the internal CA and whose CN equals that
agent (`VerifyConnection`). A stolen token is therefore useless without the
private key, which never leaves the sandbox volume. The key is 0640 and the
sandbox is granted the proxy's group (`group_add: 65532`) so it can read its
own key while the CA private key (0600) stays unreadable — asserted by the
compose CI job.

**Renewal.** A background renewer runs every half certificate lifetime: it
re-issues each agent's certificate (reusing the existing key pair, so the
published key never changes and the cert/key on disk cannot disagree) and
rewrites the files atomically (temp file + rename, certificate first). A reload
also republishes every agent's certificate, so adding agents never needs a
restart and a sandbox that stays up for days never sees an expired file.

**Isolation caveat.** The per-agent sub-directory keeps keys organised and lets
a deployment mount a single sub-directory per sandbox, but the demo mounts the
whole shared `egress-ca` volume into every sandbox, so with several agents a
sandbox could still read another agent's key. Production must use one volume
(or one network namespace) per agent. A single-agent demo does not surface this.

**Client tooling.** `curl --cert/--key` (the `egress-curl` wrapper) presents the
certificate, but most tools (git, pip, npm, language SDKs) do **not** present a
client certificate by default. With `mtls.required=true` they fail until
explicitly configured with the agent's cert/key; this is expected and is the
price of the boundary.

**Rotation.** Client certificates are short-lived (default 24h) and renewed
automatically. To rotate the whole trust root, regenerate `ca_file` (delete
`ca.pem` + `ca.pem.key`) and restart the proxy: the sandbox re-reads the new
`ca.pem` on its next start. Because the same CA signs both the MITM server
leaves and the client certificates, rotating it invalidates both at once — do it
during a maintenance window.

## Deployment assumptions (the boundary is the network)
- The sandbox is attached **only** to the `egress` network (`internal: true`),
  with no default route to the internet. Direct egress (including UDP/443
  QUIC and IP literals) must be blocked at the network layer.
- The admin listener is on a separate `admin` network, never reachable from
  the sandbox, and published on host loopback only.
- `data/` (vault, master key, CA key) is never committed and excluded from
  the build context.

## In scope for reports
Policy bypass, SSRF guard bypass, broker substitution or leak, admin guard
bypass, fail-closed regression. See `SECURITY.md`.