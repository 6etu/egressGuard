# Architecture — EgressGuard

Mermaid diagrams plus a prose account of the trust boundaries. The
boundaries below are **reprised from `THREAT_MODEL.md`** (current version
v0.7); where this file and the threat model disagree, the threat model
wins. Diagrams describe the code as read in `cmd/` and `internal/`; no CI
run was observed while writing this file — the `compose` job in
`.github/workflows/ci.yml` is the workflow that exercises the demo stack
end to end.

## 1. Components

```mermaid
flowchart TB
    Sandbox["Sandbox (untrusted)<br/>agent / MCP / executed code<br/>holds EGRESS_PHC_* placeholders only"]
    subgraph Proxy["EgressGuard proxy (single process)"]
        CONNECT["CONNECT handler<br/>deny-by-default, agent by token"]
        MITM["MITM tunnel handler<br/>per-request re-evaluation"]
        Policy["policy.Set<br/>immutable, swapped atomically"]
        Broker["broker<br/>exact-binding substitution"]
        Vault[("vault.json<br/>AES-256-GCM + AAD(secret_id)")]
        MK[("master.key")]
        CertCache["certcache<br/>internal CA + leaf cache (512)"]
        CA[("ca.pem / ca.pem.key<br/>proxy-only volume")]
        Audit["audit.Logger<br/>ring 500/200 + optional JSONL hash-chain"]
        AdminAPI["admin.Handler<br/>guard: Host → auth → Origin"]
        Dash["dashboard<br/>external JS/CSS assets, CSP"]
    end
    AdminGW["admin-gw (socat)<br/>127.0.0.1:9090 → admin network"]
    Operator["Operator browser / curl"]
    Upstream["Upstream (Internet)<br/>HTTP/1.1 forced"]

    Sandbox -- "CONNECT + token<br/>(egress net, internal)" --> CONNECT
    CONNECT --> Policy
    CONNECT --> MITM
    MITM --> Policy
    MITM --> Broker
    Broker --> Vault
    Vault --> MK
    CONNECT -. "leaf cert per validated host" .-> CertCache
    CertCache --> CA
    MITM -- "allow only, after scan" --> Upstream
    MITM --> Audit
    Operator -- "HTTPS or loopback HTTP" --> AdminGW
    AdminGW --> AdminAPI
    AdminAPI --> Dash
    AdminAPI --> Policy
    AdminAPI --> Audit
```

Notes:

- One process, two listeners: proxy (`listen_addr`, default `:8080`) and
  admin (`admin_addr`, default `127.0.0.1:9090`).
- `egress-ca` (CA cert + key) is mounted **proxy-only**; sandboxes mount
  only their own per-agent mTLS material volume.
- Admin TLS (when configured) is env-wired only:
  `EGRESS_ADMIN_TLS_CERT`/`EGRESS_ADMIN_TLS_KEY`.

## 2. Request flow: CONNECT → MITM → broker → upstream

```mermaid
sequenceDiagram
    participant S as Sandbox
    participant P as Proxy CONNECT
    participant M as MITM tunnel
    participant B as Broker
    participant U as Upstream

    S->>P: CONNECT host:443 + agent token
    P->>P: unknown token → deny_unknown_agent (403)
    P->>P: port ∉ allowed_connect_ports → deny_port (403)
    P->>P: no rule at CONNECT → deny_no_rule (403)
    P-->>S: 200 tunnel established
    Note over P,M: TLS handshake — leaf minted for the CONNECT host only;<br/>mTLS: client cert CN must equal token agent
    loop per tunneled request
        S->>M: HTTP/1.1 request (head bounded 1 MiB)
        M->>M: host ≠ CONNECT host or port ≠ CONNECT port → deny_host_mismatch
        M->>M: re-resolve agent by name in CURRENT policy<br/>revoked → deny_unknown_agent
        M->>M: Match(agent, host, port, method) → deny_no_rule if none
        alt placeholder present, broker active
            M->>B: Apply(agent, host, path, method)
            B-->>M: off-binding → deny_placeholder (403), no substitution
            B-->>M: on-binding → secret substituted (headers/query/body)
            Note over B,M: secrets resolved first — never partial substitution
        end
        M->>U: dial pinned IP (SSRF-filtered), HTTP/1.1
        U-->>M: response
        alt bound host (echo scan)
            M->>M: scan headers + trailers + body (gzip-aware)<br/>secret/placeholder echo → fail_closed echo_detected (502)
        end
        M-->>S: response (close_notify always sent)
        M->>M: audit verdict (path truncated to 1st segment,<br/>query only as SHA-256, err as fixed string)
    end
```

Key properties visible in the diagram:

- Nothing leaves before an `allow` verdict; technical failures are
  `fail_closed` (500 at CONNECT, 502 in-tunnel, silent close on
  cert/handshake failure).
- The dialed target is built from the **validated** host/port
  (`net.JoinHostPort(reqHost, reqPort)`), never from the raw `Host`.
- The sandbox-side protocol is always HTTP/1.1 (upstream version never
  leaked).

## 3. Hot reload

```mermaid
flowchart LR
    FS["fsnotify (250 ms debounce)"] --> R["Reloader.Reload()<br/>serialized (reloadMu)"]
    HUP["SIGHUP"] --> R
    API["POST /admin/reload<br/>(write token)"] --> R
    R --> L["config.Load<br/>strict decode, bounded read"]
    L --> C{"only policy/detect changed<br/>vs baseline?"}
    C -- "no → refused, field named" --> REJ["OnReject: policy_stale++<br/>running policy untouched"]
    C -- "yes" --> AP["apply: SetPolicy + SetDetection<br/>Set swapped atomically"]
    AP --> NOTE["vault contents NOT reloaded<br/>restart required (warned loudly)"]
```

`POST /admin/policy` (write token) applies a caller-supplied policy
document through the same guard; invalid documents bump
`egressguard_policy_stale` and leave the running policy untouched.

## 4. Audit hash-chain (opt-in persistence)

```mermaid
flowchart TB
    E["audit.Entry / Alert<br/>path truncated to 1st segment"] --> RING["in-memory ring<br/>500 entries / 200 alerts"]
    E --> DEC{"shouldPersist?"}
    DEC -- "deny_* / fail_closed<br/>always (if enabled)" --> P
    DEC -- "allow<br/>only if persist_allow" --> P
    DEC -- "alerts<br/>persisted when enabled" --> P
    P["persistEntry / persistAlert<br/>under persistMu"] --> CH["chainLine:<br/>seq += 1<br/>prev_hash = last hash (genesis first)<br/>hash = SHA-256(prev_hash_bytes ‖ payload)<br/>fields appended: seq, prev_hash, hash"]
    CH --> F[("audit.jsonl<br/>append-only, rotation by size")]
    CH -- "deny/fail_closed/alert: fsync" --> F
    CH -- "allow: OS-buffered" --> F
    F -. "resumeChain on reboot:<br/>seq/hash continue from last line" .-> P
    V["VerifyPersistedChain(path)<br/>seq continuity + prev_hash linkage + recompute"] -. "reads" .-> F
```

Honest limits: persistence is **off by default** (empty `persist_file` =
memory only). The strict "audit-or-die" counter
(`Logger.PersistenceFailures`, gated by `SetStrictPersistence`) is wired in
`internal/proxy` (enabled automatically when audit persistence is configured;
no config key) and refuses requests fail-closed once persistence fails.
Rotation is
by size with a bounded file count; a rotation failure is journalled as a
`fail_closed` line, not silently dropped.

## 5. Trust boundaries (reprised from THREAT_MODEL.md)

| Boundary | Who is untrusted | Enforcement | Assumed residual |
|---|---|---|---|
| Sandbox → proxy | Code in the sandbox (controls bytes, env, process) | Deny-by-default CONNECT verdict, per-agent allowlist (domain/port/method), token (+mTLS cert CN when required), bounded request heads | A process can present the agent's own mTLS key and do anything policy allows |
| Proxy → upstream | The Internet | Pinned-IP dial after range filtering (no literals), HTTP/1.1 forced, `close_notify` always sent | No QUIC/HTTP/2 upstream (deliberate) |
| Upstream → sandbox | A hostile or echoing upstream | On bound hosts: full response scan (headers/trailers/body, gzip-aware) for the substituted secret/placeholder before delivery; otherwise size caps + fail-closed | **No generic DLP**: a re-encoded secret or an unbound-host leak still passes |
| Proxy → logs/audit | Readers of logs, CSV, dashboard | Path truncated to first segment; query only as SHA-256; errors as fixed strings; never secret/placeholder values | First segment itself is visible by design (debuggability) |
| Disk (`/data`, `/ca`, audit dir) | Whoever can write these files/volumes | AES-256-GCM with AAD bound to `secret_id`; atomic temp+fsync+rename writes; CA pair validation (no orphan regeneration); hash-chained audit | File/entropy protection outside the proxy (volume perms, host hardening) is the operator's job |
| Admin → browser/local | Remote pages (rebinding/CSRF), local processes, network observers | Host allowlist, bearer auth (rate-limited, constant-time), Origin/custom-header checks, security headers; TLS mandatory off loopback | Loopback admin with **no** token is reachable by any local process; read/write token split exists in the handler but is not yet wired as binary config |
| Supply chain | Images, actions, dependencies | SHA-pinned actions/images, Trivy on the built image, SBOM on release, govulncheck/gosec/golangci-lint, seccomp profile on the proxy service | Binary signing (cosign) is a TODO in `release.yml`; not audited by a third party |

Deployment assumption underneath all of the above: the sandbox sits on an
`internal: true` network with no default route, so the proxy is its only
way out (direct egress, DNS and UDP/QUIC must fail at the network layer).
