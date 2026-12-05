# EgressGuard v0.2.0

Self-hosted, deny-by-default egress proxy for AI agents and MCP servers.

## What's new in v0.2.0
- **Audit no longer logs the query string**: `path` is the path only; the query is hashed (`query_sha256`) so a secret passed as a URL parameter never reaches the logs or CSV.
- **Open-admin warning**: the proxy warns at boot when `admin_token` is empty and `admin_addr` is not loopback.
- **`THREAT_MODEL.md`**: one-page threat model (attacker, promises, non-promises, network assumptions).
- New test `TestBrokerQueryStringNotLogged` fails if a query-string secret appears in the audit.

## Included
- CONNECT + MITM proxy, deny-by-default, per-agent allowlist (exact + wildcard domains, ports, methods).
- Hot reload (fsnotify, SIGHUP, admin API), validate-then-swap, `policy_stale` flag.
- Anti-SSRF: literal-IP refusal, `resolvePinned`, redirects not followed, per-hop policy.
- Credential brokering: AES-256-GCM, master key 0600, stdin-only `vault set`, exact-match `EGRESS_PHC_<id>` placeholders, no substitution off-binding.
- Admin API + embedded dashboard, Host/Origin/token guard, CSV/JSON export (now with `query_sha256`).
- Exfiltration heuristics: burst, large_upload, upload_ratio, suspicious_destination.
- Compose demo stack (3 networks, hardened nonroot containers).

## Quickstart (3 commands)
```bash
docker compose build
printf '%s' 'ghp_ci_fake_token_not_a_real_secret' | docker compose run --rm --no-deps -T proxy vault set -config /etc/egressguard/config.json -id gh_token
docker compose up -d
```

## Binaries
- `egressguard-linux-amd64`
- `egressguard-linux-arm64`
- `SHA256SUMS`

Built by GitHub Actions (`CGO_ENABLED=0 -trimpath -ldflags "-s -w"`), reproducible.

## Deliberate limitations
- v0.2, not audited, not for production.
- No response-body DLP, no response redaction.
- Sandbox token spoofable from the inside (mTLS per sandbox on the backlog).
- In-memory audit (500 requests / 200 alerts).
- Single-node, Compose >= 2.33.

## License
MIT.