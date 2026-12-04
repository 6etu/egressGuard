# EgressGuard

Self-hosted, deny-by-default egress proxy for AI agents and MCP servers.
CONNECT + MITM, per-agent allowlist, hot reload (SIGHUP + file watch),
credential brokering, exfiltration heuristics, embedded dashboard, and
fail-closed defaults.

## Prerequisites

- **Go 1.27+** to build from source.
- **Docker Engine 28.0+** and **Docker Compose 2.33+** for the Phase 5 compose
  demo. `gw_priority` (the field that pins the proxy's default route to the
  `outbound` network) is only honoured by Engine 28 (API 1.48) and only
  understood by Compose 2.33+. Older Compose versions do not support the field:
  the stack either fails validation or loses its default route, so every
  upstream connection fails closed.
- Linux containers. A Docker Desktop release bundling Engine 28+ works too.

## Build & run

```powershell
go build -o bin/egressguard ./cmd/egressguard
./bin/egressguard -config configs/config.json
```

The internal CA is generated on first boot and persisted to `data/ca.pem`
(+ `data/ca.pem.key`, mode 0600). Install `data/ca.pem` as the sandbox trust
root (`ca-certificates`) so the sandbox trusts only the MITM CA.

## Demo (2 minutes)

```powershell
# allowed destination -> 200
curl.exe -v --ssl-no-revoke --proxy http://127.0.0.1:8080 --cacert data/ca.pem `
  --proxy-header "X-EgressGuard-Agent: egtok_demo_7f3c9a" `
  https://api.github.com/

# denied destination -> 403 at CONNECT, logged as deny_no_rule
curl.exe -v --ssl-no-revoke --proxy http://127.0.0.1:8080 --cacert data/ca.pem `
  --proxy-header "X-EgressGuard-Agent: egtok_demo_7f3c9a" `
  https://example.com/

# clear-text HTTP -> 400 (deny_cleartext)
curl.exe -v --proxy http://127.0.0.1:8080 http://example.com/
```

`--ssl-no-revoke` is only needed because Windows curl uses schannel; on Linux
`--cacert` alone is enough.

## Policy operations (Phase 2)

```powershell
# inspect (tokens are never rendered)
curl.exe http://127.0.0.1:9090/policy
curl.exe http://127.0.0.1:9090/agents

# reload from disk (same code path as SIGHUP and file watch)
curl.exe -X POST http://127.0.0.1:9090/admin/reload

# push a policy without touching the file (GitOps style)
curl.exe -X POST -H "Content-Type: application/json" --data-binary "@new-policy.json" `
  http://127.0.0.1:9090/admin/policy
```

A rejected document returns 400/500, increments `egressguard_policy_stale`, and
leaves the running policy untouched. Set `admin_token` in the config to require
`Authorization: Bearer <token>`.

Reload triggers: `SIGHUP`, file write/create/rename/remove in the config
directory (fsnotify, 250 ms debounce), `POST /admin/reload`, `POST /admin/policy`.

## Credential brokering (Phase 3)

The sandbox only ever holds a write-only placeholder (`EGRESS_PHC_<id>`). The
proxy substitutes the real secret at egress, for one exact binding
(agent + host + path + method). A placeholder seen anywhere else — including in
a header sent to an allowlisted but unbound destination — is denied with 403
and never substituted.

```powershell
# store a secret (AES-256-GCM, master key sealed 0600 at data/master.key).
# The value is read from stdin or -value-file, never from argv: a flag value
# would be visible in /proc/<pid>/cmdline and in the shell history.
Get-Content token.txt | ./bin/egressguard vault set -config configs/config.broker.json -id gh_token
./bin/egressguard vault list -config configs/config.broker.json

# run with brokering
./bin/egressguard -config configs/config.broker.json

# bound destination: the placeholder is replaced, GitHub answers 401/200
curl.exe --ssl-no-revoke --proxy http://127.0.0.1:8080 --cacert data/ca.pem `
  --proxy-header "X-EgressGuard-Agent: egtok_demo_7f3c9a" `
  -H "Authorization: Bearer EGRESS_PHC_gh" https://api.github.com/

# exfiltration attempt: allowlisted host, unbound path -> 403 deny_placeholder
curl.exe --ssl-no-revoke --proxy http://127.0.0.1:8080 --cacert data/ca.pem `
  --proxy-header "X-EgressGuard-Agent: egtok_demo_7f3c9a" `
  -H "Authorization: Bearer EGRESS_PHC_gh" https://example.com/
```

Bindings live in the config; secrets never do. Audit entries carry
`"binding":"gh","placeholder":true` and never the secret or the placeholder
value. Substitution applies to headers, query string and body; the
`Content-Length` is recomputed after substitution.

Placeholders are matched in plain form, in percent-encoded form (any hex case)
and in any form that URL-decodes to the placeholder, so percent-encoding cannot
be used to smuggle a placeholder past detection.

## Admin API protections (Phase 2.5)

Loopback is not a boundary against a browser (DNS rebinding, the Ollama
CVE-2024-28224 class). The admin handler therefore:

- validates the `Host` header against the configured admin host, `localhost`,
  `127.0.0.1`, `::1` — anything else gets 400;
- rejects browser requests carrying a foreign `Origin` or
  `Sec-Fetch-Site: cross-site` with 403 (non-browser clients without `Origin`
  are unaffected);
- requires `Authorization: Bearer <admin_token>` when `admin_token` is set.

## Dashboard & exfiltration heuristics (Phase 4)

The dashboard is embedded in the binary (`embed.FS`, no node_modules) and served
by the admin listener, so it inherits the Host/Origin/token guard:

- `GET /` &mdash; timeline, filters by agent/verdict, alert panel, 3 s refresh;
- `GET /requests.json` &mdash; last 500 requests + last 200 alerts;
- `GET /export.csv`, `GET /export.json` &mdash; filtered export
  (`?agent=&verdict=`).

Heuristics (`detect` block, thresholds overridable):

| kind | trigger |
|---|---|
| `burst` | more than `burst_limit` requests per agent within `burst_window` |
| `large_upload` | request body above `large_body_bytes` |
| `upload_ratio` | `req_bytes / resp_bytes` above `upload_ratio_threshold` |
| `suspicious_destination` | host is a paste/collaborator-style domain (pastebin, webhook.site, ngrok, oastify, &hellip;) |

```json
"detect": { "burst_window": "10s", "burst_limit": 20, "large_body_bytes": 1048576, "upload_ratio_threshold": 10 }
```

Alerts are audit events: they are written as JSON lines, counted in
`egressguard_alerts_total`, and shown in the dashboard.

## Tests

```powershell
go test ./... -v
```

`test/integration` covers: allowed forward, unknown domain denied at CONNECT,
method mismatch denied, wildcard subdomain semantics, clear-text refused,
non-allowed CONNECT port refused, unknown agent token refused, SSRF ranges
blocked, file-watch reload (valid + invalid), and `upstream_insecure_skip_verify`
refused on a non-loopback bind.

The SIGHUP tests are `//go:build !windows` and run in CI on Linux
(`.github/workflows/ci.yml`) and in the image build; they are skipped on a
Windows dev box. Run them with:

```bash
docker run --rm -v "$PWD:/src" -w /src golang:1.27 go test ./... -v
```

## DNS in the compose stack (Phase 5, corrected mechanics)

On a user-defined Docker network, `dns:` does **not** replace the embedded
resolver: `resolv.conf` still points at `127.0.0.11`, and the `dns:` values
become the *upstream* list that the embedded resolver forwards to. Therefore:

- sidecar variant: `egressguard-dns` shares the sandbox network namespace
  (`network_mode: "service:sandbox"`) and compose sets `dns: 127.0.0.1`;
- separate-container variant: set `dns: <egressguard-dns container IP>`.

Either way the embedded resolver stays reachable from the sandbox, but its only
upstream is `egressguard-dns`, which resolves allowlisted names only — so it can
no longer be used as an exfiltration channel. Connecting the sandbox only to
`internal: true` networks already prevents forwarding to external resolvers;
the allowlisting resolver is defence in depth, not the boundary.

## Limitations (deliberate)

- Rotation is a `Provider` callback: only `FileProvider` exists so far; the
  OIDC/STS-style short-lived provider is Phase 3.1.
- An upstream that echoes the injected secret back in its response breaks the
  write-only model; response redaction is Phase 3.1.
- Placeholders are matched in headers, query and body, but bodies are buffered
  up to `max_body_bytes` (8 MiB default) and rejected beyond that.
- Admin API auth is optional (`admin_token`); bind to loopback or a separate
  admin network.
- Dashboard history is in memory only (500 requests / 200 alerts); no
  persistence, no clustering.
- Heuristics are threshold-based, not ML: tune `detect` per environment.
- Clear-text HTTP is refused, not inspected.
- Redirects are not followed by the proxy: each hop is a new proxied request.
- The sandbox token is spoofable by code inside the sandbox; the real boundary
  is the network (`internal: true` in the Phase 5 compose).
- `allow_private_networks` and `upstream_insecure_skip_verify` exist for tests
  only; the latter is refused at boot on a non-loopback bind.