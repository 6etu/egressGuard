# Changelog

All notable changes to EgressGuard are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- CLI `egressguard validate -config PATH`: reports whether the server would
  start with a document (exit 0) or the exact refusal reason (exit 1).
- CLI `egressguard explain -config PATH -agent NAME -host HOST [-port N]
  [-method M]`: explains allow/deny for a hypothetical request (exit 0 =
  allowed with the matching rule, 1 = denied, 2 = usage/config error).
- CLI `vault delete -id <id>`: revokes a vault secret (unknown id is a hard
  error). Both argument orders are accepted (`-config` before or after the
  subcommand) for `validate`, `explain` and `vault`.
- Admin TLS for non-loopback binds, wired by env only:
  `EGRESS_ADMIN_TLS_CERT` + `EGRESS_ADMIN_TLS_KEY` (both or neither).
- Opt-in persisted audit hash-chain: `seq`/`prev_hash`/`hash` (SHA-256) on
  every JSONL line, alerts persisted alongside entries, `fsync` on deny /
  fail-closed writes; chain resumes from the last line of an existing file.
- Seccomp profile `deploy/seccomp/egressguard.json`, applied to the proxy
  service in Compose and to the hardened CI smoke.
- Live vault reload: the proxy watches `broker.vault_file` (and reloads on
  SIGHUP / admin reload too), re-reads `master_key_file` + `vault_file` and
  swaps the pair atomically in `broker.FileProvider` — `vault set`, `vault
  delete` and `vault rekey` now take effect without a restart (a failed
  reload keeps the previous pair, fail-closed).
- `admin_read_token` and `admin_write_token` config keys: read-only vs
  mutating admin access wired in the shipped binary (legacy `admin_token`
  remains a write token; all tokens share the 16-character minimum).
- Fuzz targets (`FuzzPlaceholderScan`, `FuzzNormalizeHost`) now run in CI
  with a bounded `-fuzztime` on every push/PR.
- `docs/HARDENING.md`, `docs/ARCHITECTURE.md`, `CONTRIBUTING.md`, this
  changelog, and a v0.7.0 entry in `RELEASE_NOTES.md`.
- CI hardening: golangci-lint, govulncheck, gosec, coverage artifact, Trivy
  image scan on HIGH/CRITICAL fixable findings; SBOM (syft) in the release
  workflow; SHA-pinned actions; minimal workflow `permissions:`; job
  timeouts and concurrency cancellation; Dependabot.

### Changed
- Dashboard assets are external embedded files
  (`/assets/dashboard.js`, `/assets/dashboard.css`); the CSP no longer uses
  `'unsafe-inline'` or a nonce. The admin token is prompted in the browser
  and kept in JS memory only (never `localStorage`).
- Hot reload (fsnotify / SIGHUP / admin POST) may now change **only**
  `policy` and `detect`; any other field change is refused with the field
  named, and reloads are serialized. Previously such changes were silently
  ignored while the running process kept the old value.
- Audited `path` is truncated to its first segment everywhere (memory ring,
  CSV export, persisted JSONL).
- `normalizeHost` is idempotent: an already-normalized host, including IP
  literals, round-trips unchanged.
- Transport errors are logged as fixed strings (`upstream error (<op>)`),
  never as a URL (`*url.Error` text no longer reaches the audit `err` field).
- `vault rekey` purges its `.bak` backups after a successful rotation
  (previously the old master key lingered on disk).
- Bound-host responses are scanned in headers, trailers and body for the
  substituted secret/placeholder before delivery (echo fail-closed).
- Revocation takes effect on established tunnels (agent re-resolved per
  request against the current policy set).
- The dialed target is built from the validated host/port
  (`JoinHostPort`); dialed port always equals verified port.

### Fixed
- Admin on a non-loopback bind no longer serves plaintext HTTP (even with a
  token): TLS + token are both required off loopback.
- Dashboard no longer renders an empty table under a conforming browser
  (CSP-blocked inline script removed).
- Short `admin_token` values (< 16 characters) are refused at load, and the
  same minimum applies to `admin_read_token` / `admin_write_token`.
- Admin auth failures are rate-limited per IP (429) and logged; mutating
  POSTs require an `Origin` or the `X-EgressGuard-Admin` header.
- `rekey` failure paths restore `.bak` copies instead of leaving a
  half-rotated (unreadable) vault.
- Vault ciphertexts are bound to their `secret_id` via AES-GCM AAD
  (permuted ciphertexts no longer decrypt).
- CA loading refuses a lone cert or key instead of silently minting a new
  trust root over an orphaned key; only the CERTIFICATE block is published.
- Tunneled request heads are bounded (1 MiB) before parsing.
- Config decoding is strict (`DisallowUnknownFields`): a misspelled key is
  an explicit load error instead of a silent no-op.
- Demo-stack documentation: sandbox mounts only its own per-agent volume
  (the `egress-ca` volume is proxy-only), export examples carry the admin
  `Authorization` header, and `burst_limit` defaults are distinguished
  (code default 20 vs demo Compose 2).

### Security
- Phase 1 fixes P0-1, P0-2 and P1-1…P1-14 (see `THREAT_MODEL.md` §"Phase 1
  security fixes delivered"). Residuals unchanged and assumed: no generic
  response-body DLP beyond the bound-host echo check, single-node, HTTP/1.1
  upstream only, strict audit-or-die counter wired in the proxy
  (auto-enabled when persistence is configured; no config key).
  Read/write admin tokens are now exposed as config keys and the vault is
  reloaded live on change; broker bindings themselves remain non-reloadable.
- Proof note: no CI run was observed while writing this entry; claims refer
  to jobs present in `ci.yml`/`release.yml` (read, not executed).

## [0.6.0]

### Added
- Security audit fixes: stored-XSS mitigation in the admin dashboard
  (`textContent` + CSP), broker substitution safety (URL-escaped secrets, no
  whole-value decode), body cap enforced with the broker disabled, detect
  config applied on reload, SSRF Teredo/6to4 coverage.
- Hardening: constant-time token compare, atomic master-key write,
  earliest-expiry leaf eviction, lowercase host normalization, CSV
  formula-injection mitigation.
- CI: `-race` on tests, release gated on the test job.

### Included
- CONNECT + MITM proxy, deny-by-default, per-agent allowlist.
- Hot reload (fsnotify, SIGHUP, admin API).
- Anti-SSRF including Teredo/6to4.
- Credential brokering with safe substitution.
- Admin API + dashboard with CSP.
- mTLS per sandbox.
