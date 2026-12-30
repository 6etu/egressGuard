package config

import (
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

// TestWatchFileSeesAtomicReplace exercises the vault watcher path: an atomic
// temp+rename (writeFileAtomic style) must trigger onChange, and stop must
// silence it.
func TestWatchFileSeesAtomicReplace(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "vault.json")
	if err := os.WriteFile(target, []byte("v1"), 0o600); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	var calls atomic.Int64
	stop, err := WatchFile(target, 50*time.Millisecond, func() { calls.Add(1) })
	if err != nil {
		t.Fatalf("WatchFile: %v", err)
	}
	defer stop()

	tmp, err := os.CreateTemp(dir, ".vault-*")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	if _, err := tmp.Write([]byte("v2")); err != nil {
		t.Fatalf("write temp: %v", err)
	}
	_ = tmp.Close()
	if err := os.Rename(tmp.Name(), target); err != nil {
		t.Fatalf("Rename: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for calls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if calls.Load() == 0 {
		t.Fatal("onChange was not called after atomic replace")
	}

	stop()
	before := calls.Load()
	if err := os.WriteFile(target, []byte("v3"), 0o600); err != nil {
		t.Fatalf("WriteFile after stop: %v", err)
	}
	time.Sleep(200 * time.Millisecond)
	if got := calls.Load(); got != before {
		t.Fatalf("onChange called after stop: %d -> %d", before, got)
	}
}
