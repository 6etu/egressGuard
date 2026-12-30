package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// Reloader re-reads the policy document on file change (fsnotify) or on an
// explicit signal channel (SIGHUP), with a short debounce so that editors
// writing a file in several steps do not trigger a partial read.
//
// Every reload is validated before it is applied: OnLoad is only called with a
// document that passed Validate. A rejected reload leaves the running policy
// untouched and is reported to OnReject (D5, fail-closed).
type Reloader struct {
	Path     string
	OnLoad   func(*Config) error
	OnReject func(error)

	watcher  *fsnotify.Watcher
	signals  <-chan os.Signal
	done     chan struct{}
	once     sync.Once
	onLoadMu sync.Mutex
	timer    *time.Timer
	// reloadMu serializes Reload: fsnotify, SIGHUP and the admin POST can race,
	// and two applies interleaving would be a torn policy swap. baseline is the
	// last document actually applied; SeedBaseline installs the boot document so
	// the very first reload is already checked against it.
	reloadMu sync.Mutex
	baseline *Config
}

// NewReloader watches the directory containing path (so atomic renames are
// seen) and returns a reloader that is not yet running.
func NewReloader(path string, onLoad func(*Config) error, onReject func(error)) (*Reloader, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("fsnotify: %w", err)
	}
	r := &Reloader{
		Path:     path,
		OnLoad:   onLoad,
		OnReject: onReject,
		watcher:  w,
		done:     make(chan struct{}),
	}
	if err := w.Add(filepath.Dir(path)); err != nil {
		_ = w.Close()
		return nil, fmt.Errorf("watch %s: %w", filepath.Dir(path), err)
	}
	return r, nil
}

// SetSignals registers the channel that triggers a reload (SIGHUP).
func (r *Reloader) SetSignals(ch <-chan os.Signal) { r.signals = ch }

// Start runs the event loop until Stop.
func (r *Reloader) Start() { go r.loop() }

// Stop terminates the event loop and releases the watcher.
func (r *Reloader) Stop() {
	r.once.Do(func() {
		close(r.done)
		_ = r.watcher.Close()
	})
}

func (r *Reloader) loop() {
	for {
		select {
		case <-r.done:
			return
		case ev, ok := <-r.watcher.Events:
			if !ok {
				return
			}
			if filepath.Clean(ev.Name) != filepath.Clean(r.Path) {
				continue
			}
			if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename|fsnotify.Remove) == 0 {
				continue
			}
			r.schedule()
		case err, ok := <-r.watcher.Errors:
			if !ok {
				return
			}
			r.reject(fmt.Errorf("watch: %w", err))
		case _, ok := <-r.signals:
			if !ok {
				r.signals = nil
				continue
			}
			r.Reload()
		}
	}
}

func (r *Reloader) schedule() {
	r.onLoadMu.Lock()
	defer r.onLoadMu.Unlock()
	if r.timer != nil {
		return
	}
	r.timer = time.AfterFunc(250*time.Millisecond, func() {
		r.onLoadMu.Lock()
		r.timer = nil
		r.onLoadMu.Unlock()
		_ = r.Reload()
	})
}

// Reload validates and applies the document once. Calls are serialized
// (fsnotify, SIGHUP and the admin POST race otherwise). Only policy and
// detect are reloadable: if any other field differs from the baseline, the
// whole reload is refused with an error naming the field — never silently
// ignored while the running process keeps the old value. On refusal the
// running policy is untouched and OnReject is called (fail-closed).
func (r *Reloader) Reload() error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	cfg, err := Load(r.Path)
	if err != nil {
		r.reject(err)
		return err
	}
	if r.baseline != nil {
		if err := checkReloadable(r.baseline, cfg); err != nil {
			r.reject(err)
			return err
		}
	}
	if r.OnLoad != nil {
		if err := r.OnLoad(cfg); err != nil {
			r.reject(err)
			return err
		}
	}
	r.baseline = cfg
	return nil
}

// SeedBaseline installs the boot document as the reload baseline, so the
// first Reload is already refused if it changes a non-reloadable field.
// Call before Start, or before the first explicit Reload.
func (r *Reloader) SeedBaseline(c *Config) {
	r.reloadMu.Lock()
	r.baseline = c
	r.reloadMu.Unlock()
}

// Baseline returns the last applied document, or nil before any apply.
func (r *Reloader) Baseline() *Config {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()
	return r.baseline
}

// checkReloadable refuses any change outside policy and detect. The compare
// is by value on the JSON-carried fields, so an unchanged file (or one that
// only touches policy/detect) always passes.
func checkReloadable(old, next *Config) error {
	same := func(field string, a, b any) error {
		aj, _ := json.Marshal(a)
		bj, _ := json.Marshal(b)
		if string(aj) == string(bj) {
			return nil
		}
		return fmt.Errorf("reload refused: %q is not reloadable (restart the process to change it)", field)
	}
	checks := []struct {
		field string
		a, b  any
	}{
		{"listen_addr", old.ListenAddr, next.ListenAddr},
		{"admin_addr", old.AdminAddr, next.AdminAddr},
		{"admin_token", old.AdminToken, next.AdminToken},
		{"admin_read_token", old.AdminReadToken, next.AdminReadToken},
		{"admin_write_token", old.AdminWriteToken, next.AdminWriteToken},
		{"ca_file", old.CAFile, next.CAFile},
		{"allowed_connect_ports", old.AllowedConnectPorts, next.AllowedConnectPorts},
		{"max_body_bytes", old.MaxBodyBytes, next.MaxBodyBytes},
		{"upstream_timeout_seconds", old.UpstreamTimeoutSeconds, next.UpstreamTimeoutSeconds},
		{"allow_private_networks", old.AllowPrivateNetworks, next.AllowPrivateNetworks},
		{"upstream_insecure_skip_verify", old.UpstreamInsecureSkipVerify, next.UpstreamInsecureSkipVerify},
		{"mtls", old.MTLS, next.MTLS},
		{"audit", old.Audit, next.Audit},
		{"broker", old.Broker, next.Broker},
	}
	for _, c := range checks {
		if err := same(c.field, c.a, c.b); err != nil {
			return err
		}
	}
	return nil
}

func (r *Reloader) reject(err error) {
	if r.OnReject != nil {
		r.OnReject(err)
	}
}
