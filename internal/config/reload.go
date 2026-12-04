package config

import (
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

	watcher *fsnotify.Watcher
	signals <-chan os.Signal
	done    chan struct{}
	once    sync.Once
	mu      sync.Mutex
	timer   *time.Timer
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
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.timer != nil {
		return
	}
	r.timer = time.AfterFunc(250*time.Millisecond, func() {
		r.mu.Lock()
		r.timer = nil
		r.mu.Unlock()
		_ = r.Reload()
	})
}

// Reload validates and applies the document once. It returns the error instead
// of applying a partial policy.
func (r *Reloader) Reload() error {
	cfg, err := Load(r.Path)
	if err != nil {
		r.reject(err)
		return err
	}
	if r.OnLoad != nil {
		if err := r.OnLoad(cfg); err != nil {
			r.reject(err)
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