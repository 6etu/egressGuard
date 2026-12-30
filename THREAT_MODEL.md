# Threat Model — EgressGuard v0.7 (current)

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
  **truncated to its first segment only** (`/repos/…`, never later segments,
  which may carry tokens or tenant ids), the query only as its SHA-256, and a
  body hash; never a secret or a placeholder. Transport errors are logged as
  fixed strings (`upstream error (<op>)` / `request failed`), never as a URL.
- **Fail-closed**: any technical failure (cert, handshake, body, provider,
  upstream, audit write) blocks the request.
- **Mutual TLS per sandbox**: the token alone is no longer sufficient. With
  `mtls.required` the proxy verifies a per-agent client certificate during the
  TLS handshake and binds its CN to the token's agent. mTLS is **optional by
  default** (backward compatible) and **imposed outside loopback** (see
  Startup refusals).

## Startup refusals (fail-closed at boot)
- no admin token (`admin_token`, `admin_read_token`, `admin_write_token` all
  empty) **and** `admin_addr` non-loopback → refuse to start,
  unless `EGRESS_INSECURE_ALLOW_OPEN_ADMIN=true` (env only, loudly logged).
- `admin_addr` non-loopback **and no admin TLS** → refuse to start, **even
  with a token**: a bearer token over plaintext HTTP is sniffable on the path.
  Admin TLS is wired by env only — `EGRESS_ADMIN_TLS_CERT` **and**
  `EGRESS_ADMIN_TLS_KEY` (both or neither; one alone is fatal). Setting
  `admin_tls_cert`/`admin_tls_key` in the JSON document is rejected at load.
- `admin_token`, `admin_read_token` or `admin_write_token` shorter than
  **16 characters** (when non-empty) → refuse.
- `mtls.required=false` **and** `listen_addr` non-loopback → refuse to start,
  unless `EGRESS_MTLS_INSECURE_ALLOW_DISABLED=true` (env only).
- `upstream_insecure_skip_verify` on a non-loopback bind → refuse to start
  (unchanged).
Each refusal names the exact key/env that re-enables the old behaviour. The
escape hatches are env-only, never accepted in the config file, and never used
by the demo stack.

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
re-issues each agent's certificate (rotating the key pair on every forced
renewal, so a compromised key stops authenticating quickly) and
rewrites the files atomically (temp file + rename, certificate first, explicit
chmod). A reload also republishes every agent's certificate.

**Isolation.** Each agent's key lives in its own directory; the Compose demo
mounts one named volume per agent into that agent's sandbox only (see the
`mtls.client_dir` option and the per-agent volumes in `docker-compose.yml`).
The `egress-ca` volume (CA cert + key) is **proxy-only and is never mounted
in a sandbox**; the sandbox volume contains that agent's own material only.
The residual limit is stated honestly: sandboxes still share the same Docker
host and the same group, so isolation is a deployment property, not a
cryptographic one.

**Rotation.** Client certificates are short-lived (default 24h) and renewed
automatically. To rotate the whole trust root, regenerate `ca_file` (delete
both `ca.pem` and `ca.pem.key` — a lone surviving file is now refused rather
than silently regenerated over) and restart the proxy. The same CA signs both the
MITM server leaves and the client certificates, so rotating it invalidates
both at once — do it during a maintenance window (see `docs/HARDENING.md`).

## Phase 1 security fixes delivered (v0.7)
One line each; identifiers are those of `docs/IMPROVEMENT_PLAN.md` §2.

- **P0-1** Admin on a non-loopback bind refuses plaintext HTTP: admin TLS
  (`EGRESS_ADMIN_TLS_CERT`/`EGRESS_ADMIN_TLS_KEY`, env only) plus token are
  both required off loopback.
- **P0-2** Dashboard CSP fixed: JS/CSS are external embedded assets
  (`/assets/dashboard.js`, `/assets/dashboard.css`), CSP without
  `'unsafe-inline'` or nonce; token prompted in the browser and kept in JS
  memory only (never `localStorage`).
- **P1-1** Revocation is effective on established tunnels: the agent is
  re-resolved by name against the current policy set on every tunneled
  request; a revoked agent gets `deny_unknown_agent` on the next request.
- **P1-2** Dialed port = verified port: the target is built with
  `net.JoinHostPort(reqHost, reqPort)` from the validated values, a divergent
  internal port or a missing `Host` is refused (`deny_host_mismatch`).
- **P1-3** Tunneled request heads are bounded (`io.LimitReader`, 1 MiB)
  before parsing — slowloris memory is capped.
- **P1-4** Transport errors are never logged verbatim: the audit `err` field
  carries a fixed string (`upstream error (<op>)`), so a substituted secret
  in a query string cannot reach the logs through `*url.Error`.
- **P1-5** Bound-host responses are scanned (headers, trailers **and** body,
  gzip-decoded when needed) for the substituted secret/placeholder before any
  byte reaches the sandbox; an echo fails closed with `echo_detected`.
- **P1-6** `vault rekey` is crash-safe (backups restored on write failure)
  and the `.bak` copies are **purged after a successful rekey** — the old
  master key no longer lingers on disk.
- **P1-7** Secrets can be revoked without code changes: `vault delete -id`
  exists (unknown id = hard error, never a fake success). The running proxy
  watches `broker.vault_file` and also reloads on SIGHUP / admin reload: it
  re-reads `master_key_file` + `vault_file` and swaps the pair atomically
  inside `broker.FileProvider`, so `set`/`delete`/`rekey` take effect live.
  A failed reload keeps the previous pair (fail-closed); broker bindings
  stay non-reloadable.
- **P1-8** Secret-bearing writes are atomic temp-file + fsync + rename with
  explicit modes, shared with the certificate writer.
- **P1-9** CA loading validates the pair (cert/key must coexist; expiry is
  checked) and only the CERTIFICATE block is published — no silent new root
  over an orphaned key.
- **P1-10** Vault ciphertexts are bound by AES-GCM AAD to their `secret_id`:
  a ciphertext permuted between ids no longer decrypts.
- **P1-11** Stronger admin secret model: minimum token length (16), read/write
  roles wired as config keys `admin_read_token` (GET routes) and
  `admin_write_token` (mutating POSTs too), with the legacy `admin_token`
  still accepted as a write token; per-IP auth rate-limit (429 after
  repeated failures), failures logged.
- **P1-12** Mutating admin POSTs require an `Origin` or the custom
  `X-EgressGuard-Admin` header even without a token. Residual, assumed: a
  loopback admin with **no** token remains reachable by any local process
  (the non-loopback case is closed by P0-1).
- **P1-13** Audit gained integrity and durability: optional JSONL persistence
  (off by default) with a SHA-256 hash-chain (`seq`/`prev_hash`/`hash`),
  alerts persisted alongside entries, `fsync` on deny/fail-closed writes,
  path truncated to the first segment. The proxy activates strict
  "audit-or-die" automatically whenever `audit.persist_file` is set: once a
  persisted write fails, allowed requests are refused (covered by
  `TestStrictAuditFailClosesAllowedRequest`).
- **P1-14** CI/supply-chain hardening present in the workflows: `golangci-lint`,
  `govulncheck`, `gosec`, coverage upload, Trivy image scan, SBOM (syft) on
  release, SHA-pinned actions, minimal `permissions:`, timeouts, Dependabot,
  and the seccomp profile `deploy/seccomp/egressguard.json` (proxy service in
  Compose; hardened smoke in the `docker` job). Binary signing (cosign) is
  still a TODO in `release.yml` — not claimed anywhere.

## What EgressGuard does NOT promise
- **Not audited** by a third party. Not for production without an independent
  review.
- **No generic response-body DLP**: the only response scan is the bound-host
  echo check (P1-5) against the exact substituted secret/placeholder. A
  re-encoded secret, or a secret leaked by an unbound upstream, still passes.
  This residual is unchanged and assumed.
- **The sandbox can use its own key**: mTLS proves which agent a connection
  claims to be, but a process inside the sandbox can still present that
  agent's key and make any request the policy allows.
- **No QUIC / HTTP/2 upstream**: HTTP/1.1 forced; `close_notify` always sent.
  Unchanged and assumed.
- **Single-node**, Compose >= 2.33. Unchanged and assumed.
- **No live broker rebinding**: vault contents and the master key reload
  live (see P1-7), but changing `broker.bindings`/paths still requires a
  restart; config reloads may only change `policy` and `detect`.

## History of corrected limits
- **v0.2**: the query string is no longer logged (`query_sha256`).
- **v0.3**: mTLS per sandbox — the token alone is no longer sufficient.
- **v0.4**: per-agent key isolation (named volumes), startup refusals outside
  loopback, persistent audit (deny/fail_closed at minimum).
- **v0.6**: timestamped hardening notes (demo token, echo-scan false
  positives, host normalization, response cap, rekey recovery).
- **v0.7**: Phase 1 security fixes P0-1/P0-2 and P1-1…P1-14 above; admin TLS
  off loopback, hash-chained opt-in audit, CLI `validate`/`explain`,
  `vault delete`, seccomp profile. Proof levels: each fix ships regression
  tests exercised by the `test` job in `ci.yml` (read from the workflow; no
  run was observed in the session that wrote this file). Claims about the
  Compose stack refer to the `compose` job likewise.

## Deployment assumptions (the boundary is the network)
- The sandbox is attached **only** to the `egress` network (`internal: true`),
  with no default route to the internet. Direct egress (including UDP/443
  QUIC and IP literals) must be blocked at the network layer.
- The admin listener is on a separate `admin` network, never reachable from
  the sandbox, and published on host loopback only. Off loopback it requires
  the TLS + token posture above.
- `data/` (vault, master key, CA key) is never committed and excluded from
  the build context.
- The seccomp profile is applied to the proxy service in the demo stack; the
  sandboxes and `admin-gw` run with `no-new-privileges` only (see
  `docs/HARDENING.md` for validating/customising the profile).

## v0.6 hardening notes (still true)
- **Admin token**: the demo config commits a demo `admin_token`; production must set a real, high-entropy secret outside version control.
- **Echo scan false positive**: on a bound host, a response that legitimately contains the placeholder string is blocked fail-closed (by design, not a leak).
- **Host normalization**: a trailing dot, uppercase and `user@` userinfo all normalize to the same allowed host; the policy is applied to the normalized host. `normalizeHost` is idempotent — normalizing an already-normalized host (including IP literals) returns it unchanged.
- **Response size cap**: a bound response larger than `max_body_bytes` is blocked fail-closed.
- **SSRF proof**: `resolvePinned` is covered by tests (job `test`); the compose job also asserts a literal via the proxy → 403 (a direct connection fails the step). See the proof-level note in History.

## In scope for reports
Policy bypass, SSRF guard bypass, broker substitution or leak, admin guard
bypass, fail-closed regression. See `SECURITY.md`.