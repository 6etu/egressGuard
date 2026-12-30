# EgressGuard

> **v0.7 — security-hardened.** EgressGuard performs TLS
> interception (a home-grown MITM CA). It has not been reviewed by a third
> party. Do not deploy it to protect real secrets without an independent
> security review. See `THREAT_MODEL.md` for the exact promises and
> `SECURITY.md` to report a vulnerability.

Self-hosted, deny-by-default egress proxy for AI agents and MCP servers.
CONNECT + MITM, per-agent allowlist, hot reload (SIGHUP + file watch),
credential brokering, exfiltration heuristics, embedded dashboard, and
fail-closed defaults.

![CI](https://github.com/6etu/egressGuard/actions/workflows/ci.yml/badge.svg)

![Demo](docs/demo.gif)

## Prerequisites

- **Go ≥ 1.27.5** — build from source (`go.mod` requires it).
- **Docker Engine ≥ 28** (API 1.48) and **Docker Compose ≥ 2.33** — compose demo stack. `gw_priority` (default gateway selection on a multi-network container) is only honoured from Engine 28 and only understood by Compose 2.33+. Below that, the stack fails validation or loses its default route: every outbound connection is blocked (fail-closed). The versions tested in CI are in the compose job logs. (Not measured locally.)

## Why

### Problem
AI agents (LLMs, MCP servers, untrusted code) run code they do not fully control. A compromised or misbehaving agent can exfiltrate data to pastebins/webhooks, call internal services (SSRF), or send secrets to unauthorized destinations. A deny-by-default egress proxy placed between the sandbox and the outside enforces an explicit policy before any traffic.

### What the proxy guarantees
- Deny-by-default: any destination without a rule is blocked at CONNECT with 403. (Asserted by the `compose` job in `ci.yml` — `pastebin.com` → `deny_no_rule`; no run observed while writing this file.)
- No substitution off-binding: a placeholder sent to an allowed but unbound host is rejected without substitution. (Asserted by the `compose` job — `EGRESS_PHC_gh` → `example.com` → 403 `deny_placeholder`; no run observed.)
- Admin isolation: the sandbox cannot reach the admin listener. (Asserted by the `compose` job, which probes the admin network from the sandbox; no run observed.)
- Anti-SSRF: literal IPs refused, resolution + filtering of private/loopback/link-local/CGNAT/mapped-IPv6 ranges, redirects not followed, each hop re-evaluated by policy. (Tests run by the `test` job with `-race`; the `compose` job also asserts a literal via the proxy → 403.)
- Credential brokering: secret substituted at egress for one exact binding (agent + host + path + method), never in cleartext in argv, sandbox env or logs. (Tests run by the `test` job with `-race`.)
- Cleartext HTTP refused, upstream forced to HTTP/1.1, `close_notify` always sent. (Tests run by the `test` job with `-race`.)
- mTLS per sandbox (off by default, enabled in the compose demo): a per-agent client certificate is verified at CONNECT, so a stolen token alone is useless. (Asserted by the `compose` job plus integration tests in the `test` job; no run observed.)

### What the proxy does not guarantee (yet)
- No response-body DLP.
- No response redaction.
- Audit persistence is **opt-in** (`audit.persist_file`, empty = in-memory only, 500 requests / 200 alerts); when enabled, JSONL lines are hash-chained (`seq`/`prev_hash`/`hash`) and deny/fail-closed writes are `fsync`ed.
- No OIDC/STS rotation (master key in a single file).
- Single-node, no Helm chart.
- The audit/CSV logs the path only; the query string is never logged (only its SHA-256 in `query_sha256`), so a secret passed as a URL parameter does not appear in the logs or CSV.

Proof levels: each bullet names the CI job or test suite that exercises it (read from `ci.yml`); no run was observed while writing this file — the rest is code review.

## Client tooling (mTLS)

With `mtls.required` on, every tool that calls the proxy must present the agent's client certificate. The proxy publishes, per agent under `<client_dir>/<agent>/`: `cert.pem` (0644), `key.pem` (0640) and `client.pem` (certificate + key in one file, 0640). In the Compose demo each sandbox mounts only its own per-agent volume at `/etc/egressguard`, so the env vars are `EGRESS_CLIENT_CERT` and `EGRESS_CLIENT_KEY` (both under `/etc/egressguard/`).

- **curl** — `egress-curl` already passes `--cert "$EGRESS_CLIENT_CERT" --key "$EGRESS_CLIENT_KEY"`.
- **git** — `git -c http.sslCert="$EGRESS_CLIENT_CERT" -c http.sslKey="$EGRESS_CLIENT_KEY" …`, or export `GIT_SSL_CERT` / `GIT_SSL_KEY`.
- **pip** — `pip --client-cert "$(dirname "$EGRESS_CLIENT_CERT")/client.pem" …`, or set `PIP_CLIENT_CERT` to that single file. `PIP_CERT` / `REQUESTS_CA_BUNDLE` set the CA trust, **not** the client certificate.
- **npm** — registry-scoped only: in `.npmrc`, `//registry.example.com/:certfile=…` and `//registry.example.com/:keyfile=…` (the global `cert`/`key` are deprecated).
- **Python requests** — `requests.get(url, cert=("/path/cert.pem", "/path/key.pem"))` (3 lines: read the two files, pass `cert=`).
- **Node** — `new https.Agent({ cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) })`.

These recipes are documentation; only the `curl` path (`egress-curl`) is exercised by the Compose CI job.

## Hardening notes (v0.7)
- **Admin token in the demo is public**: `deploy/compose/config.json` sets `admin_token` to the demo value `egtok_admin_demo`. In production set a real, high-entropy token (≥ 16 characters, enforced at load) outside version control; off loopback, admin TLS is also required (see below).
- **Echo scan false positives**: on a host with a binding, a response that legitimately contains the placeholder string is blocked fail-closed. Intentional (fail-closed), not a leak.
- **Host normalization**: `example.com.`, `EXAMPLE.COM` and `user@example.com` all resolve to the same allowed host; the policy is applied to the normalized host.
- **Response size cap**: a bound host returning a body larger than `max_body_bytes` is blocked fail-closed.
- **Rekey recovery**: `vault rekey` backs up `master.key` and `vault.json` to `.bak`, restores them if a write fails, and **purges the `.bak` copies on success** — keep your own offline backup before rotating. `vault delete -id` revokes a secret; the running proxy watches `vault_file` and swaps the new vault/key pair live (a failed reload keeps the previous pair).

## Architecture

### Network (one line per flow)
```
sandbox ── egress ── proxy ── outbound ── Internet
proxy ── admin ── admin-gw ── 127.0.0.1:9090
```

### Compose networks
- `egress` (`internal: true`, 172.30.98.0/24): sandbox + proxy only. The sandbox cannot reach the internet or an external DNS resolver directly; the proxy is its only way out.
- `outbound` (bridge, internet): proxy only. Default route (`gw_priority: 100`).
- `admin` (172.30.99.0/24): proxy + admin-gw only. The sandbox is not attached.

### Flow direction
- Sandbox → proxy (`egress`, 8080): requests with `X-EgressGuard-Agent`.
- Proxy → upstream (`outbound`, 443): traffic allowed after policy verdict, HTTP/1.1 forced.
- Admin-gw → proxy admin (`admin`, 9090): published on `127.0.0.1:9090` on the host.
- Sandbox → admin: blocked (no network attachment, no route).

### Where secrets live
- Compose stack: named volumes.
  - `egress-data` (`/data`, proxy-only): `master.key` (mode `0600`) and `vault.json` (encrypted secrets).
  - `egress-ca` (`/ca`, **proxy-only, never mounted in a sandbox**): `ca.pem` (0644) and `ca.pem.key` (0600). Each sandbox instead mounts only its own per-agent volume (`certs-<agent>` → `/etc/egressguard`), which contains that agent's cert/key and the public `ca.pem` — the CA private key is simply absent there.
- Local build: same files under `data/` on the host.
- `data/` is never committed; excluded from the build context by `.dockerignore`.

Proof level: sandbox→admin blocked, no direct egress without the proxy, and `ca.pem.key` absent from the sandbox are asserted by the `compose` job in `ci.yml` (read from the workflow; no run observed). Hardening (`read_only`, `cap_drop: [ALL]`, `no-new-privileges`, nonroot; seccomp on the proxy service) = code review of the shipped compose/workflow files.

## Quickstart < 5 min (compose stack)

The compose stack is the main path; it is the only path covered by a CI execution proof (compose job). The order build → seed → up is mandatory: the broker loads the vault once at startup (`internal/broker` at boot in `cmd/egressguard/main.go`), and `docker compose run` fails on a static IP if the proxy is already running.

### 1. Build the images
```bash
docker compose build
```

### 2. Seed the vault BEFORE `up`
```bash
printf '%s' 'ghp_ci_fake_token_not_a_real_secret' \
  | docker compose run --rm --no-deps -T proxy \
      vault set -config /etc/egressguard/config.json -id gh_token
```

### 3. Start the stack
```bash
docker compose up -d
```

### 4. Three scenarios from the sandbox
```bash
# A) allowed destination -> 200
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}' https://example.com/

# B) destination without a rule -> curl: (56) CONNECT tunnel failed, response 403
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}' https://pastebin.com/

# C) placeholder to allowed but unbound host -> 403 deny_placeholder
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}' \
  -H 'Authorization: Bearer EGRESS_PHC_gh' https://example.com/

# D) same placeholder to the bound host (api.github.com) -> secret substituted, 401
docker compose exec -T sandbox egress-curl -sS -o /dev/null -w '%{http_code}' \
  -H 'Authorization: Bearer EGRESS_PHC_gh' https://api.github.com/
```

### 5. Dashboard, export and reset
Open http://127.0.0.1:9090 in your browser (dashboard, behind the Host/Origin guard; it prompts for the admin token and keeps it in memory only). Export verdicts — the demo config sets `admin_token`, so the header is required (without it you get 401):
```bash
curl -s -H "Authorization: Bearer ***" http://127.0.0.1:9090/export.csv
```
Full reset (removes the `egress-data` and `egress-ca` volumes):
```bash
docker compose down -v
```

### Expected results
- `example.com`: `200`, audit `verdict=allow, placeholder=false`.
- `pastebin.com`: non-zero exit; stderr carries `curl: (56) CONNECT tunnel failed, response 403` (`deny_no_rule`).
- `EGRESS_PHC_gh` → `example.com`: `403` (`deny_placeholder`, no substitution).
- `EGRESS_PHC_gh` → `api.github.com`: `401`. The 401 alone does not prove substitution (GitHub returns 401 both for the fake token and for the unsubstituted identity): the proof is the audit line — `host=api.github.com`, `verdict=allow`, `binding=gh`, `placeholder=true` — checked by CI in `/export.csv`.
- The CSV export (`/export.csv`) carries the same verdicts.

### Local build (secondary)
```powershell
go build -o bin/egressguard ./cmd/egressguard
./bin/egressguard -config configs/config.json
```
The internal CA is generated on first boot and persisted to `data/ca.pem` (+ `data/ca.pem.key`, mode `0600`). In the compose demo the `egress-ca` volume stays proxy-only; each sandbox receives the public `ca.pem` inside its own per-agent volume and uses `CURL_CA_BUNDLE=/etc/egressguard/ca.pem`, which restricts its trust to this single CA. Adding `data/ca.pem` to a system store (e.g. `ca-certificates`) adds it to the existing roots; this alone does not restrict the sandbox to the MITM CA.

## Configuration

A single JSON document. `Load()` starts from `Default()`, overlays the document, then `Validate()` (fail-closed). Source: `internal/config/config.go`.

| Field | Default (code `Default()`) | Effect |
|---|---|---|
| `listen_addr` | `:8080` | Proxy listen address. `:8080` = all interfaces: correct in a container, tighten on a bare host (prod note, §9). |
| `admin_addr` | `127.0.0.1:9090` | Admin listen address (loopback by default). |
| `admin_token` | `""` (empty) | If non-empty, requires `Authorization: Bearer <token>` on the admin API; **shorter than 16 characters = refused**. The compose demo sets `egtok_admin_demo` (so exports need the header); empty is only safe on a loopback bind. Off loopback, admin TLS (`EGRESS_ADMIN_TLS_CERT`/`EGRESS_ADMIN_TLS_KEY`, env only) is **also** required — a token over plaintext HTTP refuses to start. |
| `admin_read_token` / `admin_write_token` | `""` (empty) | Optional role split: `admin_read_token` allows GET routes only; `admin_write_token` allows mutating POSTs too. Legacy `admin_token` still counts as write; all tokens need ≥ 16 characters. |
| `ca_file` | `""` (no coded default) | Path to the persisted CA. Set it explicitly: `data/ca.pem` (local), `/ca/ca.pem` (compose). |
| `allowed_connect_ports` | `[443]` | Allowed CONNECT ports. Empty list = refuse to start. Out of 1-65535 = refuse. |
| `max_body_bytes` | `8388608` (`8 << 20`) | Maximum body size. Above it, request rejected (fail-closed). |
| `upstream_timeout_seconds` | `30` | Per-request upstream budget. `<= 0` falls back to 30 s (`Timeout()`). |
| `allow_private_networks` | `false` | `true` = SSRF guard disabled (tests only, warning at boot). |
| `upstream_insecure_skip_verify` | `false` | `true` = no upstream TLS verification. Refused at boot if `listen_addr` is not loopback. |
| `detect` | default (`DefaultDetectConfig`) | Heuristics. |
| `broker` | disabled | Brokering. |
| `policy` | — | Agents and rules (see §6). |

`detect` — source: `internal/audit/detect.go`, `DefaultDetectConfig()`; zero values fall back to these defaults (`withDefaults()`).
- `burst_window`: `10s` — burst window.
- `burst_limit`: `20` (code default) — `burst` alert above 20 requests/agent in the window. The compose demo overrides it to `2` (`deploy/compose/config.json`) so the demo scenario fires quickly; that is a demo tuning, not the default.
- `large_body_bytes`: `1048576` (1 MiB, `1 << 20`) — `large_upload` alert if body > threshold.
- `upload_ratio_threshold`: `10` — `upload_ratio` alert if `req_bytes / resp_bytes` > 10.
- `suspicious_tlds` (JSON): list of full domains — `pastebin.com`, `paste.ee`, `transfer.sh`, `file.io`, `0x0.st`, `webhook.site`, `requestbin.net`, `pipedream.net`, `ngrok.io`, `ngrok-free.app`, `trycloudflare.com`, `burpcollaborator.net`, `oastify.com`, `dnslog.cn`, `interact.sh`, `glot.io`, `termbin.com` — `suspicious_destination` alert if the host or a subdomain matches.

`broker` — `enabled` (bool), `master_key_file`, `vault_file`, `bindings[]` (see §7). If `enabled=true`: `master_key_file` and `vault_file` required, ≥ 1 binding.

## Policy

Source: `internal/policy/policy.go` (`Set`, `Agent`, `Rule`, `Match`, `Validate`) and order in `internal/proxy/proxy.go`.

### Format
```json
{
  "policy": {
    "agents": [
      {
        "name": "demo-agent",
        "token": "egtok_demo_7f3c9a",
        "rules": [
          { "domains": ["api.github.com", "*.githubusercontent.com"], "ports": [443], "methods": ["GET", "POST"] }
        ]
      }
    ]
  }
}
```
- `domains`: exact or `*.suffix`. Host normalized (lowercase, trailing dot removed). Empty, or containing `://` or `/`, = invalid.
- `ports`: empty = `[443]` (never a silent widening). Out of 1-65535 = invalid.
- `methods`: empty = any. Case-insensitive. `CONNECT` is not an application method (checked on the decrypted request).
- Agent with no rule, empty/duplicate token, empty name = invalid.

### Evaluation order
1. Method != `CONNECT` → `deny_cleartext` (400).
2. Unknown/missing agent token → `deny_unknown_agent` (403).
3. CONNECT port outside `allowed_connect_ports` → `deny_port` (403).
4. No rule at CONNECT → `deny_no_rule` (403).
5. After handshake: request host != CONNECT host → `deny_host_mismatch` (403).
6. Per-request re-evaluation: no rule → `deny_no_rule` (403).
7. Placeholder off-binding (broker active) → `deny_placeholder` (403).
8. Otherwise → `allow`. Any technical failure (leaf cert, TLS handshake, body, provider) → `fail_closed` (500 at CONNECT, 502 in the tunneled exchange; cert/handshake → close without an HTTP response). Nothing leaves before an `allow` verdict.

### Verdicts
`allow`, `deny_no_rule`, `deny_port`, `deny_unknown_agent`, `deny_host_mismatch`, `deny_placeholder`, `deny_cleartext`, `fail_closed`. Each verdict is logged (agent, method, host, port, path, `req_sha256`, status, binding) — never a secret or a placeholder value.

### Reload
Triggers: fsnotify (document write, 250 ms debounce), `SIGHUP`, `POST /admin/reload`, `POST /admin/policy`. Each reload is validated then applied (`Set` immutable, swapped atomically) and serialized. **Only `policy` and `detect` are reloadable** — a change to any other field (token, binds, broker, audit…) is refused with the field named, policy unchanged, `egressguard_policy_stale++`, error log; restart the process to apply such changes. `vault set/delete/rekey` do take effect live: the proxy watches `broker.vault_file` and swaps the vault/key pair atomically in `FileProvider` (failed reload keeps the previous pair); broker bindings themselves remain non-reloadable.

### Anti-SSRF (recap)
Literal IPs refused; resolution + filtering of private/loopback/link-local/CGNAT/mapped-IPv6 ranges, then dial the validated IP; redirects not followed; each hop re-evaluated by policy.

Proof level: defaults/verdicts read in `policy.go`/`proxy.go`; reload, SSRF, placeholder normalization, h2 non-leak, close_notify, Host/Origin guard and vault encryption are exercised by tests in the `test` job (`go test ./... -race -v`, read from `ci.yml`).

## Credential brokering

Source: `internal/broker/broker.go`, `crypto.go`, `vault.go`.

Flow: the sandbox only holds `EGRESS_PHC_<id>` placeholders (mandatory prefix). The proxy scans headers, query and body; the placeholder is detected in plain form, percent-encoded (any hex case), or decodable. Exact binding required (agent + host + path `^(?:path)$` + method): off-binding → `deny_placeholder`, no substitution. Valid binding → secrets resolved first (no partial substitution), then substituted (headers in place; query/body rewritten; `Content-Length` recomputed).

Limit: the body is buffered (readBody) only if the broker is active (proxy.go: `if p.broker != nil { readBody; broker.Apply }`).

Never logged: neither the secret value nor the placeholder value. Entries carry `"binding":"gh","placeholder":true` and `req_sha256`. The audit/CSV `path` field is the path only; the query string is never logged (only its SHA-256 in `query_sha256`), so a secret passed as a URL parameter does not reach the logs/CSV.

```json
{ "id": "gh", "agent": "demo-agent", "host": "api.github.com", "path": "/",
  "methods": ["GET"], "header": "Authorization",
  "placeholder": "EGRESS_PHC_gh", "secret_id": "gh_token" }
```

Vault: AES-256-GCM, master key in a mode `0600` file. `vault set` reads from stdin (or `-value-file`); terminal refused.

Proof level: flow and non-logging read in `broker.go`; placeholder normalization and encryption are exercised by tests in the `test` job (`-race`, read from `ci.yml`).

## Admin API / dashboard

Source: `internal/admin/api.go`, `dashboard.go`, guards (`main.go`: `adminHosts`, `adminOrigins`).

Guard (order): `Host` not in the list → `400`; token if `admin_token` set → `401` (`WWW-Authenticate: Bearer realm="egressguard"`); foreign `Origin` or `Sec-Fetch-Site: cross-site` → `403`; mutating POSTs additionally require an `Origin` or the `X-EgressGuard-Admin` header. Repeated auth failures from one IP are rate-limited (`429`, `Retry-After: 60`) and logged. The handler supports read/write token roles, wired via `admin_read_token` / `admin_write_token` (legacy `admin_token` = write). Host list: `localhost`, `127.0.0.1`, `::1` + the configured host. All admin responses carry `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.

Endpoints:
- `GET /healthz` → `ok`
- `GET /metrics` → `egressguard_requests_total`, `egressguard_allowed_total`, `egressguard_denied_total`, `egressguard_fail_closed_total`, `egressguard_policy_reloads_total`, `egressguard_policy_stale`, `egressguard_alerts_total`
- `GET /policy` — current policy (tokens never rendered)
- `GET /agents` — `{name, rules}` (tokens never rendered)
- `POST /admin/reload` — re-reads disk; invalid → `500`, policy unchanged
- `POST /admin/policy` — applies a JSON document (max 1 MiB); invalid → `400` + `egressguard_policy_stale++`
- `GET /` — embedded dashboard (external `/assets/dashboard.js` + `/assets/dashboard.css`; CSP without `'unsafe-inline'`; token prompted by the browser, kept in JS memory only)
- `GET /requests.json` — 500 requests + 200 alerts max, filters `?agent=&verdict=`
- `GET /export.csv`, `GET /export.json` — filters; CSV columns: `ts, agent, method, host, port, path, query_sha256, req_bytes, resp_bytes, status, verdict, rule, binding, placeholder, req_sha256, duration_ms, err` (`path` = path only; the query string is never logged, only its SHA-256 in `query_sha256`)

Proof level: foreign Host → 400 and foreign Origin → 403, plus CSV-export/verdict consistency, are asserted by the `compose` job in `ci.yml`; the rest is exercised by tests in the `test` job. No run was observed while writing this file.

## Deployment security

- Containers: `read_only`, `cap_drop: [ALL]`, `no-new-privileges:true`, nonroot (proxy 65532, sandbox and admin-gw 65534), `pids_limit`, `mem_limit`. tmpfs `/tmp` is set on the proxy and sandboxes only — **admin-gw has no tmpfs** (it needs none). The proxy service additionally runs under the seccomp profile `deploy/seccomp/egressguard.json`.
- CA/key separation: the `egress-ca` volume (`ca.pem` 0644 + `ca.pem.key` 0600) is proxy-only and never mounted in a sandbox; each sandbox sees only the public `ca.pem` inside its own per-agent volume, so the CA private key is absent there (not merely unreadable).
- Networks: `egress` internal, `outbound` (bridge), `admin` dedicated. The sandbox is not attached to `admin`.
- Production: `admin_token` mandatory; tightened `listen_addr` (loopback or a dedicated IP); master key rotation; backup of the `egress-data` volume. `data/`/`egress-data` never committed. `upstream_insecure_skip_verify` refused at boot on a non-loopback bind.
- Dashboard and `admin_token`: the dashboard prompts for the token in the browser and keeps it in JS memory only (never `localStorage`), sending it as `Authorization: Bearer …` on its fetches — so it works with `admin_token` set, no reverse-proxy header injection needed. Off loopback, serve the admin over TLS (`EGRESS_ADMIN_TLS_CERT`/`EGRESS_ADMIN_TLS_KEY`) or the proxy refuses to start — see `docs/HARDENING.md`.

## Tests and CI

| Job | What it proves |
|---|---|
| `test` | `go vet`, `go test ./... -race -v -coverprofile=coverage.out -covermode=atomic` (SIGHUP: `//go:build !windows`). Coverage: hot reload (incl. non-reloadable-field refusal), SSRF/IP filtering, placeholder URL normalization, upstream h2 non-leak, close_notify, Host/Origin guard, vault encryption/delete/rekey, brokering, heuristics, audit hash-chain. |
| `docker` | Image build; Trivy scan (fails on HIGH/CRITICAL fixable); image run (healthz, CA override, `-ca-file`); hardened smoke (read-only, cap-drop ALL, seccomp profile, tmpfs /data). A `lint` job also runs golangci-lint, govulncheck and gosec. |
| `compose` | Real stack execution: 403 pastebin (deny_no_rule), 200 example.com (the 200 targets example.com because api.github.com is rate-limited on shared runner IPs), 403 placeholder to unbound host, 401 placeholder to bound host (fake secret), CA private key absent from the sandbox, admin unreachable from the sandbox, direct egress without the proxy blocked, Host evil → 400, Origin evil → 403, CSV export consistent with verdicts, persistent audit retains deny verdicts across a proxy restart, no DNS/UDP egress from the sandbox, SSRF literals via the proxy → 403. |

Reproduction: follow the Quickstart (build → seed → up, then the scenarios); `go test ./... -race -v` for the Go suite. Levels (workflow read, **no run observed** while writing this file): the `compose` job asserts the verdict/guard/mTLS-isolation behaviours above; the `test` job runs the Go suite with `-race`; NOT IMPLEMENTED: Helm chart, OIDC/STS rotation, response redaction/DLP beyond the bound-host echo check, allowlisted DNS resolver, binary signing (cosign TODO in `release.yml`).

## Deliberate limitations

- No QUIC / HTTP/2 upstream (upstream forced to HTTP/1.1, `close_notify` always sent). UDP/443 (QUIC) is blocked at the network layer: the sandbox is on an `internal: true` network with no default route, so a client that tries HTTP/3 never leaves.
- No response-body DLP.
- mTLS per sandbox is available (off by default, enabled in the compose demo); when it is off, the sandbox token is spoofable by code inside.
- No response redaction (only the request body is buffered if the broker is active).
- In-memory audit by default (500 requests / 200 alerts); JSONL persistence is opt-in via `audit.persist_file` (hash-chained, deny+alerts durable, `allow` only with `persist_allow`).
- HTTP/1.1 only; single-node; Compose >= 2.33.
- The audit/CSV logs the path only; the query string is never logged (only its SHA-256 in `query_sha256`), so a secret passed as a URL parameter does not appear in the logs or CSV.
- The demo's 401 is verified in the audit (binding=gh, placeholder=true).
- The CI 200 test targets example.com because api.github.com is rate-limited on shared runner IPs (GitHub is still used for the substitution's 401).

## Troubleshooting

- `curl: (56) ... unexpected eof` after a complete HTTP response (e.g. on the 401 response): the TCP tunnel was closed without a TLS `close_notify`. Locked down by Go regression tests (commit 14ad411).
- Unframed h2 response that blocks the client until timeout: an unframed HTTP/2 response; the proxy forces HTTP/1.1 on the exchange, the upstream h2 must not leak. Locked down by Go regression tests (commit 64de8b5).
- Unexpected `deny_placeholder`: the placeholder is present but the binding (agent + host + path + method) does not match the destination; or the vault was not loaded (order build → seed → up).
- Admin unreachable: Host/Origin check, or the admin listener is not published (admin-gw socat on 127.0.0.1:9090), or `admin_token` required (401 without the `Authorization` header), or — off loopback — the proxy refused to start without admin TLS (`EGRESS_ADMIN_TLS_CERT`/`EGRESS_ADMIN_TLS_KEY`); check with `egressguard validate`.
- `gw_priority` ignored if Docker Engine < 28: the default route is lost; the stack fails or outbound connections are blocked (fail-closed).

## Backlog / roadmap, Security, License

Backlog (NOT EXECUTED): Helm chart, OIDC/STS rotation, response redaction, allowlisted DNS resolver, dashboard pagination, HTTP/2 upstream, WebSocket, allow-cleartext.

License: MIT (see `LICENSE`).