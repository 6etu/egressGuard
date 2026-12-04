//go:build !windows

// SIGHUP does not exist on Windows, so the signal-delivery path is exercised
// on Linux (CI) and inside the container. The file-watch path is covered by
// reload_test.go on every platform.
package integration

import (
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"testing"

	"github.com/egressguard/egressguard/internal/config"
)

func TestSIGHUPInvalidReloadKeepsPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeConfig(t, path, validPolicy)

	var applied, rejects int32
	reloader, err := config.NewReloader(path,
		func(c *config.Config) error {
			atomic.AddInt32(&applied, 1)
			return nil
		},
		func(err error) { atomic.AddInt32(&rejects, 1) },
	)
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	reloader.SetSignals(hup)
	reloader.Start()
	defer reloader.Stop()

	if err := reloader.Reload(); err != nil {
		t.Fatalf("initial reload: %v", err)
	}
	if got := atomic.LoadInt32(&applied); got != 1 {
		t.Fatalf("applied = %d after initial reload, want 1", got)
	}

	writeConfig(t, path, `{"policy": {"agents": [{"name": "", "token": "x"}]}}`)
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("kill: %v", err)
	}

	waitFor(t, "SIGHUP rejection", func() bool { return atomic.LoadInt32(&rejects) >= 1 })

	if got := atomic.LoadInt32(&applied); got != 1 {
		t.Fatalf("policy swapped after invalid SIGHUP: applied = %d, want 1", got)
	}
}

func TestSIGHUPValidReloadApplies(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	writeConfig(t, path, validPolicy)

	var applied int32
	reloader, err := config.NewReloader(path,
		func(c *config.Config) error {
			atomic.AddInt32(&applied, 1)
			return nil
		},
		func(err error) { t.Errorf("unexpected reject: %v", err) },
	)
	if err != nil {
		t.Fatalf("NewReloader: %v", err)
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	reloader.SetSignals(hup)
	reloader.Start()
	defer reloader.Stop()

	writeConfig(t, path, validPolicy2)
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatalf("kill: %v", err)
	}

	waitFor(t, "SIGHUP apply", func() bool { return atomic.LoadInt32(&applied) >= 1 })
}