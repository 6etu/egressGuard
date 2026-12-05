# EgressGuard v0.3.0

Self-hosted, deny-by-default egress proxy for AI agents and MCP servers.

## What's new in v0.3.0
- **mTLS per sandbox**: each agent gets a short-lived client certificate signed by the internal CA (clientAuth EKU, CN = agent name). The token still decides the policy verdict at CONNECT (403 codes unchanged); the certificate is verified during the TLS handshake and its CN must match the token's agent. A stolen token is useless without the private key.
- Certificates are published per agent (`<agent>/cert.pem`, `<agent>/key.pem`), written atomically, renewed automatically at half their lifetime, and picked up on policy reload.
- `mtls.required` is off by default (backward compatible, with a startup warning) and on in the Compose demo.
- Proven in CI: the compose job runs the 9 end-to-end verdicts with mTLS enabled, and `go test` covers valid, missing and wrong-agent certificates.

## Included
- CONNECT + MITM proxy, deny-by-default, per-agent allowlist (exact + wildcard domains, ports, methods).
- Hot reload (fsnotify, SIGHUP, admin API), validate-then-swap, `policy_stale` flag.
- Anti-SSRF: literal-IP refusal, `resolvePinned`, redirects not followed, per-hop policy.
- Credential brokering: AES-256-GCM, master key 0600, stdin-only `vault set`, exact-match `EGRESS_PHC_<id>` placeholders, no substitution off-binding.
- Admin API + embedded dashboard, Host/Origin/token guard, CSV/JSON export (with `query_sha256`).
- Exfiltration heuristics: burst, large_upload, upload_ratio, suspicious_destination.
- Compose demo stack (3 networks, hardened nonroot containers).
- mTLS per sandbox (off by default, enabled in the Compose demo).

## Binaries
- `egressguard-linux-amd64`
- `egressguard-linux-arm64`
- `SHA256SUMS`

## Deliberate limitations
- v0.3, not audited, not for production.
- No response-body DLP, no response redaction.
- mTLS is optional, and most tools (git, pip, npm, SDKs) need explicit client-certificate configuration. Sandboxes sharing group 65532 can read each other's keys: use one volume per agent in production.
- In-memory audit (500 requests / 200 alerts).
- Single-node, Compose >= 2.33.

## License
MIT.