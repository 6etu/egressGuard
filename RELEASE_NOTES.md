# EgressGuard v0.5.0

Self-hosted, deny-by-default egress proxy for AI agents and MCP servers.

## What's new in v0.5.0
- **Response echo fail-closed**: on hosts with a credential binding, the upstream response is buffered and scanned for the substituted secret or placeholder before any byte reaches the sandbox; a match is blocked fail-closed (502). gzip bodies are decoded for scanning. This is not DLP: a re-encoded secret still passes.
- **Real client key rotation**: the client key pair is rotated at each renewal; the previous key is accepted for 5 minutes so in-flight connections survive. `vault rekey` re-encrypts all secrets to a new master key (read from stdin, never argv) with `.bak` backup and restore-on-failure.
- **Per-agent key isolation**: one named volume per agent; a sandbox mounts only its own. The demo adds a second agent and sandbox.
- **DNS/UDP egress test**: the compose job compares the proxy's outbound network with the sandbox and fails if the sandbox resolves via 1.1.1.1 or sends UDP to 8.8.8.8:443.
- **Env-only insecure hatches**: `insecure_allow_open_admin` and `mtls.insecure_allow_disabled` are set only via environment variables; using one logs a fail-closed line. A key present in the config file is refused at load.
- **SAN identity**: client certificates carry a DNS SAN equal to the agent id; CN and SAN must both equal the agent exactly (no prefix, empty or wildcard).
- **Strict method match**: policy methods are normalized to uppercase at load and compared strictly, so `get`/`Get` are rejected while `GET` is allowed.
- **Agent-id rule**: `[a-z0-9-]{1,64}`, rejecting empty, `.` and `..`.
- **SSRF compose test**: a literal fetched through the proxy must return 403 (a direct connection fails the step).

## Included
- CONNECT + MITM proxy, deny-by-default, per-agent allowlist (exact + wildcard domains, ports, methods).
- Hot reload (fsnotify, SIGHUP, admin API), validate-then-swap, `policy_stale` flag.
- Anti-SSRF: literal-IP refusal, `resolvePinned`, redirects not followed, per-hop policy.
- Credential brokering: AES-256-GCM, master key 0600, stdin-only `vault set`/`vault rekey`, exact-match `EGRESS_PHC_<id>` placeholders, no substitution off-binding.
- Admin API + embedded dashboard, Host/Origin/token guard, CSV/JSON export (with `query_sha256`).
- Exfiltration heuristics: burst, large_upload, upload_ratio, suspicious_destination.
- mTLS per sandbox (off by default, enabled in the Compose demo).
- Persistent JSONL audit (deny/fail_closed at minimum, size rotation).

## Binaries
- `egressguard-linux-amd64`
- `egressguard-linux-arm64`
- `SHA256SUMS`

## Deliberate limitations
- v0.5, not audited, not for production.
- No response-body DLP / redaction; the echo scan is not DLP (a re-encoded secret still passes).
- mTLS is optional, and most tools need explicit client-certificate configuration. Sandboxes share the same Docker host and group: use one volume per agent in production.
- In-memory audit plus an optional JSONL file.
- Single-node, Compose >= 2.33.

## License
MIT.