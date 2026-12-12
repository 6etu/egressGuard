package proxy_test

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/egressguard/egressguard/internal/config"
)

func writeConfig(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timeout waiting for %s", what)
}

const validPolicy = `{
  "listen_addr": "127.0.0.1:0",
  "admin_addr": "127.0.0.1:0",
  "allowed_connect_ports": [443],
  "max_body_bytes": 1048576,
  "upstream_timeout_seconds": 5,
  "policy": {"agents": [{"name": "a", "token": "tok_a", "rules": [{"domains": ["api.github.com"], "ports": [443]}]}]}
}`

const validPolicy2 = `{
  "listen_addr": "127.0.0.1:0",
  "admin_addr": "127.0.0.1:0",
  "allowed_connect_ports": [443],
  "max_body_bytes": 1048576,
  "upstream_timeout_seconds": 5,
  "policy": {"agents": [{"name": "b", "token": "tok_b", "rules": [{"domains": ["example.com"], "ports": [443]}]}]}
}`

// TestFileWatchReloadAppliesValidDocument covers the fsnotify path, which is
// the same code path on every platform.
func TestFileWatchReloadAppliesValidDocument(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeConfig(t, path, validPolicy)

	var mu sync.Mutex
	var applied []*config.Config
	reloader, err := config.NewReloader(path,
		func(c *config.Config) error {
			mu.Lock()
			applied = append(applied, c)
			mu.Unlock()
			return nil
		},
		func(err error) { t.Errorf("unexpected reject: %v", err) },
	)
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	reloader.Start()
	defer reloader.Stop()

	if err := reloader.Reload(); err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	writeConfig(t, path, validPolicy2)

	waitFor(t, "applied policy b", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(applied) >= 2
	})

	mu.Lock()
	defer mu.Unlock()
	if got := applied[len(applied)-1].Policy.Agents[0].Name; got != "b" {
		t.Fatalf("last applied agent = %q, want b", got)
	}
}

// TestFileWatchInvalidReloadKeepsPolicy is the key fail-closed assertion: an
// invalid document on disk must never replace the running policy.
func TestFileWatchInvalidReloadKeepsPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeConfig(t, path, validPolicy)

	var mu sync.Mutex
	var applied []*config.Config
	rejects := 0
	reloader, err := config.NewReloader(path,
		func(c *config.Config) error {
			mu.Lock()
			applied = append(applied, c)
			mu.Unlock()
			return nil
		},
		func(err error) {
			mu.Lock()
			rejects++
			mu.Unlock()
		},
	)
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}
	reloader.Start()
	defer reloader.Stop()

	if err := reloader.Reload(); err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	writeConfig(t, path, `{"policy": {"agents": [{"name": "", "token": "x"}]}}`)

	waitFor(t, "rejected reload", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return rejects >= 1
	})

	mu.Lock()
	defer mu.Unlock()
	if len(applied) != 1 {
		t.Fatalf("policy was swapped %d times, want 1 (invalid reload must not apply)", len(applied))
	}
	if applied[0].Policy.Agents[0].Name != "a" {
		t.Fatalf("running agent = %q, want a", applied[0].Policy.Agents[0].Name)
	}
}

// TestInsecureSkipVerifyRequiresLoopback documents the hard failure added in
// Phase 2: the flag is refused on a non-loopback bind.
func TestInsecureSkipVerifyRequiresLoopback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	writeConfig(t, path, `{
      "listen_addr": "0.0.0.0:8080",
      "admin_addr": "127.0.0.1:9090",
      "allowed_connect_ports": [443],
      "max_body_bytes": 1048576,
      "upstream_timeout_seconds": 5,
      "upstream_insecure_skip_verify": true,
      "policy": {"agents": [{"name": "a", "token": "t", "rules": [{"domains": ["example.com"]}]}]}
    }`)
	if _, err := config.Load(path); err == nil {
		t.Fatal("expected config load to fail for insecure upstream on a wildcard bind")
	}
}
