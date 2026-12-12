package config

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/egressguard/egressguard/internal/broker"
	"github.com/egressguard/egressguard/internal/policy"
)

// validDoc is a minimal document that passes Validate. Mutations are applied
// by string replacement so each test shows exactly what it breaks.
const validDoc = `{
  "listen_addr": "127.0.0.1:0",
  "admin_addr": "127.0.0.1:0",
  "allowed_connect_ports": [443],
  "max_body_bytes": 1048576,
  "upstream_timeout_seconds": 5,
  "policy": {"agents": [{"name": "a", "token": "tok_a", "rules": [{"domains": ["api.github.com"], "ports": [443]}]}]}
}`

func writeCfg(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func rewriteCfg(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("rewrite config: %v", err)
	}
}

// --- Load: strict decoding -------------------------------------------------

func TestLoadUnknownTopLevelKeyRefused(t *testing.T) {
	path := writeCfg(t, strings.Replace(validDoc, `"listen_addr"`, `"bogus_key": 1, "listen_addr"`, 1))
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "bogus_key") {
		t.Fatalf("err = %v, want an error naming the unknown key bogus_key", err)
	}
}

func TestLoadUnknownNestedKeyRefused(t *testing.T) {
	path := writeCfg(t, strings.Replace(validDoc, `"name": "a"`, `"name": "a", "bogus_nested": true`, 1))
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "bogus_nested") {
		t.Fatalf("err = %v, want an error naming the unknown key bogus_nested", err)
	}
}

func TestLoadOversizedFileRefused(t *testing.T) {
	body := validDoc + strings.Repeat(" ", (4<<20)+1)
	path := writeCfg(t, body)
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("err = %v, want a size refusal", err)
	}
}

func TestLoadValidDocumentAccepted(t *testing.T) {
	path := writeCfg(t, validDoc)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:0" || cfg.MaxBodyBytes != 1048576 {
		t.Fatalf("unexpected cfg: %+v", cfg)
	}
}

// --- Validate: bounds ------------------------------------------------------

func validCfg() *Config {
	c := Default()
	c.ListenAddr = "127.0.0.1:0"
	c.AdminAddr = "127.0.0.1:0"
	c.Policy = policy.Set{Agents: []policy.Agent{{
		Name: "a", Token: "tok_a",
		Rules: []policy.Rule{{Domains: []string{"api.github.com"}, Ports: []int{443}}},
	}}}
	return c
}

func TestValidateMaxBodyTooLargeRefused(t *testing.T) {
	c := validCfg()
	c.MaxBodyBytes = (64 << 20) + 1
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "max_body_bytes") {
		t.Fatalf("err = %v, want refusal naming max_body_bytes", err)
	}
	c.MaxBodyBytes = 64 << 20
	if err := c.Validate(); err != nil {
		t.Fatalf("64 MiB exactly: err = %v, want nil", err)
	}
}

func TestValidateUpstreamTimeoutTooLargeRefused(t *testing.T) {
	c := validCfg()
	c.UpstreamTimeoutSeconds = 601
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "upstream_timeout_seconds") {
		t.Fatalf("err = %v, want refusal naming upstream_timeout_seconds", err)
	}
	c.UpstreamTimeoutSeconds = 600
	if err := c.Validate(); err != nil {
		t.Fatalf("600s: err = %v, want nil", err)
	}
	// <= 0 keeps the documented Timeout() fallback (30s), it is not refused.
	c.UpstreamTimeoutSeconds = 0
	if err := c.Validate(); err != nil {
		t.Fatalf("0 (fallback): err = %v, want nil", err)
	}
}

func TestValidateShortAdminTokenRefused(t *testing.T) {
	c := validCfg()
	c.AdminToken = "short"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "admin_token") {
		t.Fatalf("err = %v, want refusal naming admin_token", err)
	}
	// 16 characters is the accepted boundary; empty stays allowed by
	// Validate (loopback-only posture is enforced by ValidateStartup).
	c.AdminToken = "0123456789abcdef"
	if err := c.Validate(); err != nil {
		t.Fatalf("16-char token: err = %v, want nil", err)
	}
	c.AdminToken = ""
	if err := c.Validate(); err != nil {
		t.Fatalf("empty token: err = %v, want nil", err)
	}
}

// --- ValidateStartup: TLS for non-loopback admin ---------------------------

func TestValidateStartupNonLoopbackAdminTokenWithoutTLSRefused(t *testing.T) {
	c := &Config{
		AdminAddr:  "0.0.0.0:9090",
		ListenAddr: "127.0.0.1:0",
		AdminToken: "0123456789abcdef0123",
	}
	err := c.ValidateStartup()
	if err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("err = %v, want a refusal naming the missing admin TLS", err)
	}
}

func TestValidateStartupNonLoopbackAdminTokenWithTLSAccepted(t *testing.T) {
	c := &Config{
		AdminAddr:    "0.0.0.0:9090",
		ListenAddr:   "127.0.0.1:0",
		AdminToken:   "0123456789abcdef0123",
		AdminTLSCert: "/tmp/admin.crt",
		AdminTLSKey:  "/tmp/admin.key",
	}
	if err := c.ValidateStartup(); err != nil {
		t.Fatalf("err = %v, want nil (token + TLS configured)", err)
	}
}

func TestValidateStartupNonLoopbackAdminTLSOnlyWithoutTokenRefused(t *testing.T) {
	// TLS alone does not authenticate the caller: an open admin API over
	// HTTPS is still open. Token AND TLS are both required off-loopback.
	c := &Config{
		AdminAddr:    "0.0.0.0:9090",
		ListenAddr:   "127.0.0.1:0",
		AdminTLSCert: "/tmp/admin.crt",
		AdminTLSKey:  "/tmp/admin.key",
	}
	if err := c.ValidateStartup(); err == nil {
		t.Fatal("err = nil, want refusal (TLS without token is still open)")
	}
}

// --- Reload: non-reloadable fields ------------------------------------------

func newTestReloader(t *testing.T, path string, applied *[]*Config, rejects *int) *Reloader {
	t.Helper()
	var mu sync.Mutex
	rl, err := NewReloader(path,
		func(c *Config) error {
			mu.Lock()
			*applied = append(*applied, c)
			mu.Unlock()
			return nil
		},
		func(err error) {
			mu.Lock()
			*rejects++
			mu.Unlock()
		})
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	t.Cleanup(rl.Stop)
	return rl
}

const adminTokenDoc = `{
  "listen_addr": "127.0.0.1:0",
  "admin_addr": "127.0.0.1:0",
  "admin_token": "0123456789abcdef0123",
  "allowed_connect_ports": [443],
  "max_body_bytes": 1048576,
  "upstream_timeout_seconds": 5,
  "policy": {"agents": [{"name": "a", "token": "tok_a", "rules": [{"domains": ["api.github.com"], "ports": [443]}]}]}
}`

func TestReloadRefusesAdminTokenChange(t *testing.T) {
	path := writeCfg(t, adminTokenDoc)
	boot, err := Load(path)
	if err != nil {
		t.Fatalf("Load boot: %v", err)
	}
	var applied []*Config
	rejects := 0
	rl := newTestReloader(t, path, &applied, &rejects)
	rl.SeedBaseline(boot)

	if err := rl.Reload(); err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	changed := strings.Replace(adminTokenDoc, "0123456789abcdef0123", "fedcba9876543210fedc", 1)
	rewriteCfg(t, path, changed)
	err = rl.Reload()
	if err == nil || !strings.Contains(err.Error(), "admin_token") {
		t.Fatalf("err = %v, want refusal naming admin_token", err)
	}
	if len(applied) != 1 {
		t.Fatalf("applied %d times, want 1 (token change must not apply)", len(applied))
	}
	if rejects != 1 {
		t.Fatalf("rejects = %d, want 1", rejects)
	}
}

func TestReloadRefusesListenChange(t *testing.T) {
	path := writeCfg(t, validDoc)
	boot, err := Load(path)
	if err != nil {
		t.Fatalf("Load boot: %v", err)
	}
	var applied []*Config
	rejects := 0
	rl := newTestReloader(t, path, &applied, &rejects)
	rl.SeedBaseline(boot)
	if err := rl.Reload(); err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	rewriteCfg(t, path, strings.Replace(validDoc, `"listen_addr": "127.0.0.1:0"`, `"listen_addr": "127.0.0.1:9999"`, 1))
	err = rl.Reload()
	if err == nil || !strings.Contains(err.Error(), "listen_addr") {
		t.Fatalf("err = %v, want refusal naming listen_addr", err)
	}
	if len(applied) != 1 {
		t.Fatalf("applied %d times, want 1", len(applied))
	}
}

func TestReloadPolicyOnlyAccepted(t *testing.T) {
	path := writeCfg(t, validDoc)
	boot, err := Load(path)
	if err != nil {
		t.Fatalf("Load boot: %v", err)
	}
	var applied []*Config
	rejects := 0
	rl := newTestReloader(t, path, &applied, &rejects)
	rl.SeedBaseline(boot)
	if err := rl.Reload(); err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	v2 := strings.Replace(validDoc, `"name": "a"`, `"name": "b"`, 1)
	v2 = strings.Replace(v2, "api.github.com", "example.com", 1)
	rewriteCfg(t, path, v2)
	if err := rl.Reload(); err != nil {
		t.Fatalf("policy-only reload: %v", err)
	}
	if len(applied) != 2 || applied[1].Policy.Agents[0].Name != "b" {
		t.Fatalf("applied = %v, want second apply with agent b", applied)
	}
	if rejects != 0 {
		t.Fatalf("rejects = %d, want 0", rejects)
	}
}

func TestReloadConcurrentCallsSerialized(t *testing.T) {
	path := writeCfg(t, validDoc)
	var inFlight atomic.Int32
	var maxInFlight atomic.Int32
	rl, err := NewReloader(path, func(c *Config) error {
		n := inFlight.Add(1)
		for {
			m := maxInFlight.Load()
			if n <= m || maxInFlight.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		inFlight.Add(-1)
		return nil
	}, func(error) {})
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	defer rl.Stop()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = rl.Reload()
		}()
	}
	wg.Wait()
	if got := maxInFlight.Load(); got != 1 {
		t.Fatalf("max concurrent OnLoad = %d, want 1 (Reload must be serialized)", got)
	}
}

// --- Vault delete (CLI underlying op) ---------------------------------------
//
// The `vault delete` CLI in cmd/egressguard/main.go is a thin wrapper around
// broker.Vault.Delete + Save and exits via log.Fatalf, so it is not unit
// testable without a refactor outside this lot's perimeter. This pins the
// fail-closed contract the CLI relies on: an unknown id is an error, never a
// silent success.

func TestVaultDeleteUnknownIDRefused(t *testing.T) {
	v := &broker.Vault{Version: 1, Secrets: map[string]string{"known": "ciphertext"}}
	if err := v.Delete("typo-id"); err == nil || !strings.Contains(err.Error(), "unknown secret id") {
		t.Fatalf("err = %v, want unknown-secret-id refusal", err)
	}
	if err := v.Delete("known"); err != nil {
		t.Fatalf("delete known id: %v", err)
	}
	if _, ok := v.Secrets["known"]; ok {
		t.Fatal("secret still present after Delete")
	}
}
