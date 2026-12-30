package broker

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestFileProviderReloadSwapsSecretLive: a vault rewritten on disk (vault set)
// is visible to the running provider after Reload, without rebuilding the
// Broker or restarting anything.
func TestFileProviderReloadSwapsSecretLive(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	vaultPath := filepath.Join(dir, "vault.json")

	key, err := LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	v := &Vault{Version: 1, Secrets: map[string]string{}}
	if err := v.Put(key, "gh", "old-secret"); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := v.Save(vaultPath); err != nil {
		t.Fatalf("Save: %v", err)
	}

	fp := &FileProvider{Vault: v, Key: key}
	if got, err := fp.Get(context.Background(), "gh"); err != nil || got != "old-secret" {
		t.Fatalf("before reload: got %q, %v", got, err)
	}

	// Simulate `egressguard vault set -id gh` writing new contents from disk.
	v2, err := LoadVault(vaultPath)
	if err != nil {
		t.Fatalf("LoadVault: %v", err)
	}
	if err := v2.Put(key, "gh", "new-secret"); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := v2.Save(vaultPath); err != nil {
		t.Fatalf("Save: %v", err)
	}

	if err := fp.Reload(keyPath, vaultPath); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if got, err := fp.Get(context.Background(), "gh"); err != nil || got != "new-secret" {
		t.Fatalf("after reload: got %q, %v, want new-secret", got, err)
	}
}

// TestFileProviderReloadDeleteRevokes: `vault delete` followed by a reload
// makes the secret unavailable fail-closed (no stale boot-time copy).
func TestFileProviderReloadDeleteRevokes(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	vaultPath := filepath.Join(dir, "vault.json")

	key, err := LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	v := &Vault{Version: 1, Secrets: map[string]string{}}
	if err := v.Put(key, "gh", "s3cr3t"); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := v.Save(vaultPath); err != nil {
		t.Fatalf("Save: %v", err)
	}
	fp := &FileProvider{Vault: v, Key: key}

	v.Delete("gh")
	if err := v.Save(vaultPath); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if err := fp.Reload(keyPath, vaultPath); err != nil {
		t.Fatalf("Reload: %v", err)
	}
	if _, err := fp.Get(context.Background(), "gh"); err == nil {
		t.Fatal("deleted secret still resolves after reload")
	}
}

// TestFileProviderReloadFailClosed: a corrupt vault or missing key is an error
// and the previously loaded pair stays active (no partial swap).
func TestFileProviderReloadFailClosed(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	vaultPath := filepath.Join(dir, "vault.json")

	key, err := LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	v := &Vault{Version: 1, Secrets: map[string]string{}}
	v.Put(key, "gh", "good")
	if err := v.Save(vaultPath); err != nil {
		t.Fatalf("Save: %v", err)
	}
	fp := &FileProvider{Vault: v, Key: key}

	if err := os.WriteFile(vaultPath, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := fp.Reload(keyPath, vaultPath); err == nil {
		t.Fatal("Reload accepted corrupt vault")
	}
	if got, err := fp.Get(context.Background(), "gh"); err != nil || got != "good" {
		t.Fatalf("after failed reload: got %q, %v, want previous good secret", got, err)
	}

	// Missing key must not be created by Reload.
	if err := os.Remove(keyPath); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := fp.Reload(keyPath, vaultPath); err == nil {
		t.Fatal("Reload accepted missing key")
	}
	if _, err := os.Stat(keyPath); !os.IsNotExist(err) {
		t.Fatalf("Reload recreated the master key: stat err = %v", err)
	}
}

// TestFileProviderReloadConcurrentGets exercises the mutex under -race: Gets
// in flight during a swap always see a consistent pair.
func TestFileProviderReloadConcurrentGets(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "master.key")
	vaultPath := filepath.Join(dir, "vault.json")

	key, err := LoadOrCreateKey(keyPath)
	if err != nil {
		t.Fatalf("LoadOrCreateKey: %v", err)
	}
	v := &Vault{Version: 1, Secrets: map[string]string{}}
	v.Put(key, "gh", "s3cr3t")
	if err := v.Save(vaultPath); err != nil {
		t.Fatalf("Save: %v", err)
	}
	fp := &FileProvider{Vault: v, Key: key}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if got, err := fp.Get(context.Background(), "gh"); err != nil || got != "s3cr3t" {
					t.Errorf("Get: got %q, %v", got, err)
					return
				}
			}
		}()
	}
	for j := 0; j < 50; j++ {
		if err := fp.Reload(keyPath, vaultPath); err != nil {
			t.Errorf("Reload: %v", err)
		}
	}
	wg.Wait()
}
