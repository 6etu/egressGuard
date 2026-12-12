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

# EgressGuard v0.7.0

Self-hosted, deny-by-default egress proxy for AI agents and MCP servers.

## What's new in v0.7.0 — Phase 1 (security) + Phase 2 (performance)

### Security (Phase 1)
- **Admin TLS off loopback (P0-1)**: a non-loopback `admin_addr` now refuses
  plaintext HTTP — even with a token. Set both `EGRESS_ADMIN_TLS_CERT` and
  `EGRESS_ADMIN_TLS_KEY` (env only) or bind to loopback. See migration below.
- **Dashboard CSP (P0-2)**: JS/CSS are external embedded assets; the CSP has
  no `'unsafe-inline'` and no nonce. The dashboard prompts for the admin
  token and keeps it in JS memory only (never `localStorage`).
- **Tunnel revocation (P1-1)**, **dialed port = verified port (P1-2)**,
  **bounded tunneled request heads (P1-3)**: a revoked agent loses access on
  the very next tunneled request; internal port divergence is refused.
- **No secret in error logs (P1-4) / response echo scan (P1-5)**: transport
  errors are logged as fixed strings; bound-host responses (headers,
  trailers, body) are scanned for the substituted secret before delivery.
- **Vault**: crash-safe `rekey` with `.bak` purged on success (P1-6), new
  `vault delete` (P1-7), atomic writes (P1-8), validated CA loading (P1-9),
  AES-GCM AAD bound to `secret_id` (P1-10). Short admin tokens (< 16 chars)
  are refused; admin auth failures are rate-limited per IP (P1-11); mutating
  POSTs require `Origin`/custom header (P1-12).
- **Audit integrity (P1-13)**: opt-in JSONL persistence now hash-chains every
  line (`seq`/`prev_hash`/`hash`), persists alerts, and `fsync`s deny /
  fail-closed writes. The audited `path` is truncated to its first segment.
- **Supply chain (P1-14)**: golangci-lint, govulncheck, gosec, Trivy, SBOM
  (syft, release workflow), SHA-pinned actions, Dependabot, and
  `deploy/seccomp/egressguard.json` (proxy service in Compose; hardened
  smoke in the `docker` job). Binary signing (cosign) remains a TODO in
  `release.yml`.

### Performance (Phase 2)
- Hot paths measured before/after; policy matching and broker substitution
  improved materially with zero reported regressions in the measured set.
  **Raw numbers are not copied here** — see `docs/PERFORMANCE.md` for the
  benchmarks, methodology and limits (non-isolated shared machine).

### CLI
- `egressguard validate -config PATH` — would this document start the server?
- `egressguard explain -config PATH -agent NAME -host HOST [-port N] [-method M]`
- `egressguard vault set|list|delete|rekey` (see SECURITY.md for semantics).
  Both argument orders work: `-config` before or after the subcommand.

## Behaviour changes operators must know
- **Non-loopback admin without TLS refuses to start** (token alone no longer
  suffices). Loopback binds are unchanged.
- **Reload refuses any change outside `policy` and `detect`**, naming the
  field; restart the process to apply such changes. Reloads are serialized.
- **Persisted audit now records deny + alerts with a hash-chain**; `path` is
  truncated to the first segment everywhere (memory ring, CSV, JSONL).
- **`normalizeHost` is idempotent**: an already-normalized host (including
  IP literals) round-trips unchanged — no behavioural widening.
- **`vault set`/`delete`/`rekey` while running take effect at the next
  restart** (logged loudly). `rekey` purges its `.bak` backups on success:
  keep your own backup of `master.key` + `vault.json` before rotating.

## Migration guide (minimal)
1. Admin off loopback: generate a cert/key pair, export
   `EGRESS_ADMIN_TLS_CERT` + `EGRESS_ADMIN_TLS_KEY`, restart. (Demo stack:
   the throwaway cert in `deploy/compose/tls/` already does this — never
   reuse it outside the lab. See `docs/HARDENING.md`.)
2. Lengthen any `admin_token` shorter than 16 characters, then restart.
3. If you relied on hot-reloading token/bind/broker fields: move those edits
   to a restart; keep reloads for `policy`/`detect` only. Run
   `egressguard validate -config …` before any deploy.
4. Enable `audit.persist_file` if you need durable deny records; verify the
   chain with the audit verifier described in `docs/HARDENING.md`.

## Proof levels (honest)
No run was observed while writing these notes. Defects above refer to jobs
present in `.github/workflows/ci.yml` (`test` runs `go vet` + `go test ./…
-race -v -coverprofile=…`; `docker` builds + Trivy + hardened smoke with
seccomp; `compose` exercises the demo stack end to end) and the `release`
workflow (SBOM step). Read them as "verified by CI job X if that job ran
green", never as an observed execution. Cosign signing, Helm, OIDC/STS
rotation and generic response DLP are **not** shipped.

## Included
- CONNECT + MITM proxy, deny-by-default, per-agent allowlist.
- Hot reload (fsnotify, SIGHUP, admin API) — `policy`/`detect` only.
- Anti-SSRF, credential brokering, per-sandbox mTLS, admin TLS off loopback.
- Admin API + dashboard (external assets, CSP), metrics, CLI validate/explain.

## Binaries
- `egressguard-linux-amd64`
- `egressguard-linux-arm64`
- `SHA256SUMS`
- `sbom` artifact (syft, release workflow)

## License
MIT.
