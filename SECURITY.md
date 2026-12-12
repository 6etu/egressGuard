# Security Policy

## Reporting a vulnerability

EgressGuard is a security tool and has **not** been audited by a third party.
If you find a vulnerability, please report it privately — do not open a public
issue.

- **Preferred:** use GitHub's private vulnerability reporting:
  https://github.com/6etu/egressGuard/security/advisories/new

Please include:
- a description of the issue and its impact,
- steps to reproduce (config, policy, and a minimal request),
- the EgressGuard version / commit.

## Scope

In scope: policy bypass, SSRF guard bypass, credential-broker substitution or
leak, admin guard bypass, fail-closed regressions.

Out of scope (known, deliberate limitations — see `THREAT_MODEL.md` "What
EgressGuard does NOT promise"): no generic response-body DLP/redaction (only
the bound-host echo check), single-node, HTTP/1.1 upstream only.

## Operator requirements worth reporting as misconfigurations

These are enforced at boot (fail-closed); a report that one is bypassable is
in scope. No response-time promise is made for fixes — reports are
acknowledged on a best-effort basis and fixes ship in a later tag.

- **Admin TLS off loopback**: a non-loopback `admin_addr` refuses to start
  without **both** `EGRESS_ADMIN_TLS_CERT` and `EGRESS_ADMIN_TLS_KEY` (env
  only, never the JSON file) — even with a token. One variable alone is
  fatal. The only escape is `EGRESS_INSECURE_ALLOW_OPEN_ADMIN=true` (env
  only, loudly logged); it must never reach a production environment.
- **Admin token length**: a non-empty `admin_token` under **16 characters**
  is refused at load. Generate at least 16 characters of high entropy, store
  it outside version control, and rotate it by restarting the proxy (token
  changes are not reloadable — see below).
- **Admin roles**: the admin handler supports read (GET routes) and write
  (mutating `POST /admin/*`) tokens; the legacy `admin_token` counts as
  write. The shipped binary currently wires the legacy token only — do not
  assume separate read/write tokens are active until config keys exist.
  Repeated auth failures from one IP are rate-limited (429).
- **Vault administration**: `vault delete -id <id>` revokes a secret
  (unknown id is a hard error); `vault rekey` rotates the master key,
  restores `.bak` copies on write failure, and **purges them on success**.
  Both require a proxy **restart** to take effect on a running instance —
  the proxy logs this loudly; a "still substituted after delete" report
  without a restart is expected behaviour, not a bypass.
- **Reload surface**: hot reload may change only `policy` and `detect`;
  any other field change is refused with the field named (restart to
  apply). `DisallowUnknownFields` is enforced — a typo'd key is an error,
  never silently ignored.
- **mTLS off loopback**: `mtls.required=false` on a non-loopback
  `listen_addr` is refused unless `EGRESS_MTLS_INSECURE_ALLOW_DISABLED=true`
  (env only).

## Response

The maintainer aims to acknowledge reports within a few days — this is a
best-effort aim, not a committed SLA. Fixes are released as a new tag with
CI-built binaries; no fix timeline is promised.