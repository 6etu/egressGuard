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
- **Spoofable sandbox token**: `X-EgressGuard-Agent` can be forged by code
  inside the sandbox. The real boundary is the network (`internal: true`),
  not the token. mTLS per sandbox is on the backlog.
- **No QUIC / HTTP/2 upstream**: HTTP/1.1 forced; `close_notify` always sent.
- **In-memory audit**: 500 requests / 200 alerts, lost on restart.
- **Single-node**, Compose >= 2.33.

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