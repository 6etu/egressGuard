# Hardening guide (operator)

Operator-facing hardening for EgressGuard v0.7. Everything below describes
behaviour **as implemented in the current code**; where a capability exists
in a library type but is not yet wired into the binary, this guide says so
explicitly instead of implying a config key.

> Proof note: no CI run was observed while writing this guide. References
> to CI jobs (`test`, `docker`, `compose` in `.github/workflows/ci.yml`)
> mean "the job exists in the workflow and exercises this"; they are not
> claims about a specific green run.

## 1. Admin TLS (required off loopback)

A non-loopback `admin_addr` refuses to start without admin TLS — **even
with a token set** (P0-1). The cert/key pair is wired by environment only:

```bash
export EGRESS_ADMIN_TLS_CERT=/path/to/admin.pem
export EGRESS_ADMIN_TLS_KEY=/path/to/admin.key
egressguard -config /etc/egressguard/config.json
```

Rules enforced by the binary:

- Both variables must be set, or neither. Exactly one set is fatal.
- `admin_tls_cert` / `admin_tls_key` in the JSON document are **rejected at
  load** (same env-only discipline as the insecure escape hatches).
- With both set, the admin listener serves HTTPS (`ListenAndServeTLS`);
  otherwise it serves plaintext (loopback binds only, in practice).
- The only bypass is `EGRESS_INSECURE_ALLOW_OPEN_ADMIN=true` (env only,
  loudly logged at boot). Never set it outside a throwaway test.

### Generating a certificate

Self-signed (lab / single-host admin behind a private network):

```bash
openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout admin.key -out admin.pem -days 365 \
  -subj "/CN=egressguard-admin" \
  -addext "subjectAltName=DNS:egressguard-admin,IP:127.0.0.1"
chmod 0600 admin.key
```

Production: use a certificate from your internal CA whose SAN matches the
hostname/IP operators actually connect to, and distribute the CA to the
operator machines. The demo stack ships a throwaway self-signed pair under
`deploy/compose/tls/` (wired via env in `docker-compose.yml`) — **never
reuse it outside the lab**.

### Verifying

```bash
egressguard validate -config /etc/egressguard/config.json   # with env set
curl --cacert admin.pem -H "Authorization: Bearer ***" https://<admin-host>:9090/healthz
```

`validate` applies the same env wiring and startup checks as a real boot
(`loadForCLI`), without starting the server.

## 2. Seccomp profile

`deploy/seccomp/egressguard.json` is an allowlist profile
(`defaultAction: SCMP_ACT_ERRNO`, arch map for x86_64 and aarch64). It is
applied to the **proxy service** in `docker-compose.yml`
(`seccomp=./deploy/seccomp/egressguard.json`) and to the hardened smoke in
the CI `docker` job. The sandboxes and `admin-gw` carry
`no-new-privileges` only — they are untrusted/demo workloads, not the
enforcement point.

### Validate / test before deploying

```bash
# 1. JSON must parse and name the expected archMap:
python3 -m json.tool deploy/seccomp/egressguard.json > /dev/null && echo ok

# 2. Smoke the exact local image path (mirrors the CI hardened smoke):
docker run --rm -d --name egressguard-hard --read-only --cap-drop ALL \
  --security-opt seccomp=./deploy/seccomp/egressguard.json \
  --tmpfs /data:rw,noexec,nosuid,size=64m,uid=65532,gid=65532,mode=0700 \
  -p 9091:9090 -v "$PWD/configs:/etc/egressguard:ro" \
  -e EGRESS_INSECURE_ALLOW_OPEN_ADMIN=true \
  -e EGRESS_MTLS_INSECURE_ALLOW_DISABLED=true \
  egressguard:ci -config /etc/egressguard/config.json \
  -admin-addr 0.0.0.0:9090 -ca-file /data/ca.pem
curl -fsS http://127.0.0.1:9091/healthz && echo healthy
docker rm -f egressguard-hard
```

(Adjust `-p`/`-v` to your layout; the point is: read-only rootfs + cap-drop
ALL + this profile + a healthz probe, exactly the posture the `docker` job
asserts.)

### Customising

- Start from the shipped profile; **add syscalls, never loosen the default
  action**. A missing syscall surfaces as `EPERM`/`ENOSYS` failures in the
  proxy log — reproduce under the profile, add the single syscall, re-test.
- Keep `archMap` covering every architecture you run (x86_64, aarch64 are
  shipped). An unlisted architecture falls back to the default action.
- Re-run the smoke above after every change, then the full test suite
  (`go test ./... -race`). Do not ship a profile change untested against a
  running proxy: seccomp failures are silent at the Docker layer.

## 3. Admin token roles (read vs write)

Behaviour, not code: the admin handler's `Options` (internal/admin) define
three token slots.

- **Legacy `admin_token`** — the shipped binary wires it as a **write**
  token (full access, including mutating `POST /admin/*`).
- **`admin_read_token`** — read-only: GET routes (dashboard data, exports,
  `/policy`, `/agents`, `/metrics`, `/healthz`).
- **`admin_write_token`** — full access including mutating POSTs. If legacy
  and explicit tokens are set together, the explicit ones take precedence
  for their role and the legacy token still counts as write. All configured
  tokens share the 16-character minimum.

Enforcement details (all in the guard, same for every role):

- Mutating routes (`POST /admin/policy`, `POST /admin/reload`, any
  `POST /admin/*`) require the write level; a read token gets **403**
  ("write token required"), no/invalid token gets **401** +
  `WWW-Authenticate: Bearer realm="egressguard"`.
- Repeated failures from one IP are rate-limited: after the configured
  number of failed attempts in the window (defaults in code: 10 per
  minute), the guard answers **429** with `Retry-After: 60`. Failures are
  logged (IP, path, method — never the presented token).
- Tokens are compared in constant time and empty expected tokens never
  match.
- A non-empty token shorter than **16 characters** is refused at config
  load (`MinAdminTokenLen`).

The three JSON keys (`admin_token`, `admin_read_token`,
`admin_write_token`) are non-reloadable: changing them requires a restart
(a reload refuses the change and names the field). A **loopback admin with
no token at all** remains reachable by any local process (assumed residual
P1-12); mutating POSTs still require an `Origin` or the
`X-EgressGuard-Admin` custom header even then.

## 4. Master-key rotation (`vault rekey`)

```bash
# new key: base64 of exactly 32 bytes, on stdin — never argv
printf '%s' "$(openssl rand -base64 32)" | \
  egressguard vault rekey -config /etc/egressguard/config.json
```

Semantics as implemented:

- The vault is re-encrypted in memory first; the current `master_key_file`
  and `vault_file` are backed up to `<file>.bak`.
- Writes are atomic (temp file + fsync + rename). If either write fails,
  both `.bak` copies are restored and the command exits non-zero — you
  never get a half-rekeyed, unreadable vault from a handled failure.
- **On success the `.bak` copies are purged** (P1-6): the old master key
  does not linger on disk. Consequence: `rekey` is not its own undo. Before
  rotating, take your own backup of `master.key` + `vault.json` (0600,
  offline) — after a successful rekey there is nothing on disk to restore
  from except that external backup.
- The running proxy reloads the vault live: it watches `broker.vault_file`
  (and also reloads on SIGHUP / admin reload), re-reads `master_key_file` +
  `vault_file`, and swaps the pair atomically in `FileProvider`. A failed
  reload (corrupt vault, missing key) keeps the previous pair active and is
  logged; restart if you need to be sure the running process saw your edit.
- Restore procedure (only from your external backup): stop the proxy,
  restore both files together (key and vault are a pair — restoring one
  without the other yields an unreadable vault), `chmod 0600`, restart,
  then verify with `egressguard validate …` and a bound-host smoke request.

## 5. Secret revocation (`vault delete`)

```bash
egressguard vault delete -config /etc/egressguard/config.json -id gh_token
# or: egressguard -config /etc/egressguard/config.json vault delete -id gh_token
```

- Unknown id = hard error (fail-closed): a typo never looks like a
  successful revocation.
- Takes effect live: the proxy reloads the vault on file change (and on
  SIGHUP / admin reload), so the deleted secret stops resolving on the next
  request. Requests already in flight keep the copy they resolved.

## 6. CA rotation (full regeneration)

The internal CA signs both MITM leaves and per-agent mTLS client certs.
There is no planned double-root overlap in the current code: rotation is a
**full regeneration in a maintenance window**.

1. Announce a window; sandboxes will fail TLS until they receive the new CA.
2. Stop the proxy; delete **both** `ca.pem` and `ca.pem.key` (`ca_file` and
   its key sibling). Deleting only one is now refused at boot (no silent
   new root over an orphaned key — P1-9).
3. Restart: a fresh CA is generated, client certs are re-minted and
   republished per agent.
4. Redistribute the new `ca.pem` to every sandbox trust store
   (`CURL_CA_BUNDLE` & co.) and verify one bound-host and one denied-host
   request per agent.
5. Old per-agent client certs are invalid immediately (chains to the old
   root) — expected, not an incident.

## 7. Production deployment checklist

- [ ] **Admin bind**: loopback, **or** non-loopback with
      `EGRESS_ADMIN_TLS_CERT`+`EGRESS_ADMIN_TLS_KEY` set (env only) and a
      ≥16-char admin token (`admin_token`, or the split
      `admin_read_token`/`admin_write_token`). Never
      `EGRESS_INSECURE_ALLOW_OPEN_ADMIN` in prod. Confirm with
      `egressguard validate`.
- [ ] **MTLS harness present**: `mtls.required=true` with a real
      `client_dir`; every sandbox mounts **only its own** per-agent volume.
      Smoke: cross-agent cert/token mismatch is refused (covered by tests
      in the `test` job; the Compose stack asserts per-agent isolation in
      the `compose` job — read the workflow, no run observed here).
- [ ] **Audit persistent**: set `audit.persist_file` (JSONL). Deny +
      fail-closed lines always persist; `allow` lines persist only with
      `persist_allow=true`. Alerts persist alongside entries. Verify the
      hash-chain with the verifier (`VerifyPersistedChain` in
      `internal/audit`, exercised by tests) after enabling — a broken chain
      means the file was edited or truncated. Note the honest limit: the
      strict "audit-or-die" counter (`PersistenceFailures`) is wired in the
      proxy: enabled automatically whenever persistence is configured (no
      config key); if you
      embed the logger, poll it and stop serving when it moves. Default
      (off) behaviour: a failed persist write is logged, requests keep
      flowing.
- [ ] **Never the demo configs in prod**: `deploy/compose/config.json`
      commits demo tokens (`egtok_admin_demo`, agent tokens), `burst_limit:
      2` tuned for the demo scenario, and the throwaway TLS pair in
      `deploy/compose/tls/`. Production configs are generated, secret-free
      of demo values, and stored outside version control.
- [ ] **Reload discipline**: reloads change only `policy`/`detect` — anything
      else is refused by name; restart to apply. Keep `egressguard validate`
      in the deploy pipeline.
- [ ] **Backups**: `master.key` + `vault.json` together (0600, offline),
      CA pair, and the persisted audit file. Test one restore.
- [ ] **Network**: sandbox on an internal network with no default route;
      proxy alone on outbound; admin never reachable from sandboxes.
- [ ] **Seccomp**: proxy runs with
      `deploy/seccomp/egressguard.json` (validated per §2) plus
      `read_only`, `cap_drop: [ALL]`, `no-new-privileges`.
