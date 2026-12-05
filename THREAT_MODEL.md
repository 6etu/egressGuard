# Threat Model — EgressGuard v0.4

## Who is the attacker
Code running inside the sandbox: an AI agent, an MCP server, or untrusted
code the agent executes. The attacker controls the process, its environment,
and the bytes it sends. It does **not** control the proxy, the policy
document, the vault, or the host network.

## What EgressGuard promises (current)
- **Deny-by-default**: nothing leaves the proxy before an explicit `allow`
  verdict (CONNECT + MITM, per-agent policy on domains, ports, methods).
- **No credential leak by substitution**: the sandbox only holds
  `EGRESS_PHC_<id>` placeholders; the real secret is substituted at egress
  for one exact binding (agent + host + path + method). Off-binding = 403,
  no substitution.
- **Anti-SSRF**: literal IPs refused; private/loopback/link-local/CGNAT/
  mapped-IPv6 ranges filtered; redirects not followed; each hop re-checked.
- **Audit without secrets**: the audit/CSV/persisted log records the path
  (never the query string, only its SHA-256) and a body hash; never a secret
  or a placeholder.
- **Fail-closed**: any technical failure (cert, handshake, body, provider,
  upstream, audit write) blocks the request.
- **Mutual TLS per sandbox**: the token alone is no longer sufficient. With
  `mtls.required` the proxy verifies a per-agent client certificate during the
  TLS handshake and binds its CN to the token's agent. mTLS is **optional by
  default** (backward compatible) and **imposed outside loopback** (see
  Startup refusals).

## Startup refusals (fail-closed at boot)
- `admin_token` empty **and** `admin_addr` non-loopback → refuse to start,
  unless `insecure_allow_open_admin: true`.
- `mtls.required=false` **and** `listen_addr` non-loopback → refuse to start,
  unless `mtls.insecure_allow_disabled: true`.
- `upstream_insecure_skip_verify` on a non-loopback bind → refuse to start
  (unchanged).
Each refusal names the exact config key to set. The escape hatches exist for
tests and are never used by the demo stack.

## Mutual TLS per sandbox and certificate rotation
When `mtls.required` is true the proxy mints a short-lived client certificate
per agent at boot, signed by the internal EgressGuard CA (CN = agent name
verbatim, clientAuth EKU), and publishes it under a per-agent directory
(`<client_dir>/<agent>/cert.pem` 0644, `<client_dir>/<agent>/key.pem` 0640,
plus a combined `<client_dir>/<agent>/client.pem` 0640 for tools that take a
single file). At CONNECT the proxy still resolves the agent from the token for
the initial fail-closed routing decision, then during the TLS handshake it
**requires** a client certificate that chains to the internal CA and whose CN
equals that agent (`VerifyConnection`). A stolen token is therefore useless
without the private key.

**Renewal.** A background renewer runs every half certificate lifetime: it
re-issues each agent's certificate (reusing the existing key pair, so the
published key never changes and the cert/key on disk cannot disagree) and
rewrites the files atomically (temp file + rename, certificate first, explicit
chmod). A reload also republishes every agent's certificate.

**Isolation.** Each agent's key lives in its own directory; the Compose demo
mounts one named volume per agent into that agent's sandbox only (see the
`mtls.client_dir` option and the per-agent volumes in `docker-compose.yml`).
The residual limit is stated honestly: sandboxes still share the same Docker
host and the same group, so isolation is a deployment property, not a
cryptographic one.

**Rotation.** Client certificates are short-lived (default 24h) and renewed
automatically. To rotate the whole trust root, regenerate `ca_file` (delete
`ca.pem` + `ca.pem.key`) and restart the proxy. The same CA signs both the
MITM server leaves and the client certificates, so rotating it invalidates
both at once — do it during a maintenance window.

## What EgressGuard does NOT promise
- **Not audited** by a third party. Not for production.
- **No response-body DLP / redaction**: an upstream that echoes the secret
  back in its response breaks the write-only model.
- **The sandbox can use its own key**: mTLS proves which agent a connection
  claims to be, but a process inside the sandbox can still present that
  agent's key and make any request the policy allows.
- **No QUIC / HTTP/2 upstream**: HTTP/1.1 forced; `close_notify` always sent.
- **Single-node**, Compose >= 2.33.

## History of corrected limits
- **v0.2**: the query string is no longer logged (`query_sha256`).
- **v0.3**: mTLS per sandbox — the token alone is no longer sufficient.
- **v0.4**: per-agent key isolation (named volumes), startup refusals outside
  loopback, persistent audit (deny/fail_closed at minimum).

## Deployment assumptions (the boundary is the network)
- The sandbox is attached **only** to the `egress` network (`internal: true`),
  with no default route to the internet. Direct egress (including UDP/443
  QUIC and IP literals) must be blocked at the network layer.
- The admin listener is on a separate `admin` network, never reachable from
  the sandbox, and published on host loopback only.
- `data/` (vault, master key, CA key) is never committed and excluded from
  the build context.

## v0.6 hardening notes
- **Admin token**: the demo config commits a demo `admin_token`; production must set a real, high-entropy secret outside version control.
- **Echo scan false positive**: on a bound host, a response that legitimately contains the placeholder string is blocked fail-closed (by design, not a leak).
- **Host normalization**: a trailing dot, uppercase and `user@` userinfo all normalize to the same allowed host; the policy is applied to the normalized host.
- **Response size cap**: a bound response larger than `max_body_bytes` is blocked fail-closed.
- **Rekey recovery**: `vault rekey` writes `.bak` copies of the master key and vault and restores them if a write fails; if the proxy will not start after a rekey, restore both from `.bak` and restart.
- **SSRF proof**: `resolvePinned` is covered by `go test`; the compose job also asserts a literal via the proxy → 403 (a direct connection fails the step).

## In scope for reports
Policy bypass, SSRF guard bypass, broker substitution or leak, admin guard
bypass, fail-closed regression. See `SECURITY.md`.