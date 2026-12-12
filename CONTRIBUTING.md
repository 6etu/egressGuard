# Contributing to EgressGuard

Thanks for contributing. EgressGuard is a security tool: correctness and
fail-closed behaviour outrank features. When in doubt, open an issue before
opening a large PR.

## Prerequisites

- **Go ≥ 1.27.5** — `go.mod` requires `go 1.27.5` (the minimum patch: 1.27.4
  has reachable stdlib vulnerabilities flagged by govulncheck; a 1.27.4
  toolchain refuses to build rather than shipping them).
- **Docker Engine ≥ 28** and **Docker Compose ≥ 2.33** — only for the demo
  stack (`gw_priority` requires API 1.48 / Compose 2.33+). Go-only work does
  not need Docker.

### Windows note (`-buildvcs=false`)

If `git` is broken or slow on your machine, builds/tests can fail while
stamping VCS info. Pass `-buildvcs=false` to opt out:

```powershell
go test -buildvcs=false ./...
go build -buildvcs=false -o bin/egressguard.exe ./cmd/egressguard
```

## Commands

```bash
# build
go build -o bin/egressguard ./cmd/egressguard

# vet + full test suite (race detector, as in CI job `test`)
go vet ./...
go test ./... -race -v

# short fuzz runs (targets: FuzzPlaceholderScan, FuzzNormalizeHost)
go test -run=NONE -fuzz=FuzzNormalizeHost -fuzztime=30s ./internal/policy/
go test -run=NONE -fuzz=FuzzPlaceholderScan -fuzztime=30s ./internal/broker/

# benchmarks (see docs/PERFORMANCE.md for the measured baseline)
go test -bench=. -benchmem -run=NONE -count=3 ./internal/policy/

# config sanity checks without starting the server
egressguard validate -config configs/config.json
egressguard explain -config configs/config.json -agent demo-agent -host example.com
```

CI (`.github/workflows/ci.yml`) runs, in order: `test` (vet + race tests +
coverage artifact), `lint` (golangci-lint, govulncheck, gosec — config in
`.golangci.yml`), `docker` (image build, Trivy, hardened smoke with the
seccomp profile `deploy/seccomp/egressguard.json`), and `compose` (the full
demo stack end to end). Run the equivalent locally before pushing; note
that the SIGHUP reload tests are `//go:build !windows`.

## Conventions

- **Conventional Commits** (`feat:`, `fix:`, `security:`, `docs:`, `perf:`,
  `ci:`, `test:` …), one logical change per commit.
- **One PR per theme** (security / perf / feature / docs), branched from
  `main`; never push directly to `main`.
- **Every security fix ships its regression test in the same commit.**
  A fix without a test that fails before and passes after will be sent
  back. Prefer the existing `*_test.go` files and table-driven style.
- **Never hardcode a secret** — not in code, config, tests or docs. Test
  fixtures use obviously-fake values (e.g. `ghp_ci_fake_token_…`). Real
  tokens/keys live outside version control; `data/` is never committed.
- **Fail closed.** New error paths deny/block rather than degrade open;
  if you must add an escape hatch, make it env-only, loudly logged, and
  refused in the JSON config (the existing pattern — see
  `EGRESS_INSECURE_ALLOW_OPEN_ADMIN`).
- **No new dependencies without justification** (stdlib preferred; the
  module's only direct dependency today is `fsnotify`).
- **No performance claim without a benchmark.** Optimisations land with
  before/after numbers in `docs/PERFORMANCE.md` (medians, `-count=3`).
- **Docs honesty:** never write "PROVEN BY CI" / "COVERED BY go test"
  unless the named job/test exists in `ci.yml` or the tree — and if you did
  not observe the run, say which job would exercise it instead of claiming
  a green result.
- Run `gofmt` on touched files; keep comments explaining *why*, matching
  the existing style.

## Reporting vulnerabilities

Do not open a public issue — see `SECURITY.md` (GitHub private vulnerability
reporting). Operator requirements and known residuals live in
`SECURITY.md` and `THREAT_MODEL.md`; deployment hardening in
`docs/HARDENING.md`.
