# EgressGuard v0.6.0

Self-hosted, deny-by-default egress proxy for AI agents and MCP servers.

## What's new in v0.6.0
- Security audit fixes: stored XSS in admin dashboard (textContent + CSP), broker substitution safety (URL-escaped secrets, no whole-value decode), body cap enforced when broker disabled, detect config applied on reload, SSRF Teredo/6to4 coverage.
- Lower-severity hardening: constant-time token compare, atomic master-key write, earliest-expiry leaf eviction, lowercase host normalization, CSV formula-injection mitigation.
- CI: -race on tests, release gated on test job.

## Included
- CONNECT + MITM proxy, deny-by-default, per-agent allowlist.
- Hot reload (fsnotify, SIGHUP, admin API).
- Anti-SSRF including Teredo/6to4.
- Credential brokering with safe substitution.
- Admin API + dashboard with CSP.
- mTLS per sandbox.

## Binaries
- `egressguard-linux-amd64`
- `egressguard-linux-arm64`
- `SHA256SUMS`

## License
MIT.
