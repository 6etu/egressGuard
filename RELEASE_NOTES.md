# EgressGuard v0.1.0

Self-hosted, deny-by-default egress proxy for AI agents and MCP servers.
First public release.

## Included
- CONNECT + MITM proxy, deny-by-default, per-agent allowlist (exact + wildcard domains, ports, methods).
- Hot reload (fsnotify 250 ms debounce, SIGHUP, admin API), validate-then-swap, `policy_stale` flag.
- Anti-SSRF: literal-IP refusal, `resolvePinned` (private/loopback/link-local/CGNAT/mapped-IPv6 filtering), redirects not followed, per-hop policy.
- Credential brokering: AES-256-GCM, master key file 0600, stdin-only `vault set`, exact-match `EGRESS_PHC_<id>` placeholders, no substitution off-binding.
- Admin API + embedded dashboard, Host/Origin/token guard, CSV/JSON export.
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

## CI proof
Verified by CI run #13 on commit 6955446 (jobs test, docker, compose — all green).

## Deliberate limitations
- No QUIC / HTTP/2 upstream (HTTP/1.1 forced, close_notify always sent).
- No response-body DLP, no response redaction.
- Sandbox token spoofable from the inside (mTLS per sandbox on the backlog).
- In-memory audit (500 requests / 200 alerts).
- Single-node, Compose >= 2.33.

## License
MIT.