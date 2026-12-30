package config

import (
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// WatchFile calls onChange (debounced by debounce) whenever path is written,
// created or atomically replaced inside its directory. Watching the directory
// (not the file) is required to see temp-file + rename writes. It never reads
// the file itself; callers do that inside onChange so the same validation and
// fail-closed path applies. The returned stop function is safe to call once.
func WatchFile(path string, debounce time.Duration, onChange func()) (func(), error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}
	if err := w.Add(filepath.Dir(path)); err != nil {
		_ = w.Close()
		return nil, err
	}
	stop := make(chan struct{})
	var once sync.Once
	go func() {
		clean := filepath.Clean(path)
		var timer *time.Timer
		var timerC <-chan time.Time
		for {
			select {
			case <-stop:
				if timer != nil {
					timer.Stop()
				}
				return
			case ev, ok := <-w.Events:
				if !ok {
					return
				}
				if filepath.Clean(ev.Name) != clean {
					continue
				}
				if ev.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Rename) == 0 {
					continue
				}
				if timer != nil {
					timer.Stop()
				}
				timer = time.NewTimer(debounce)
				timerC = timer.C
			case <-timerC:
				timer = nil
				timerC = nil
				onChange()
			case _, ok := <-w.Errors:
				if !ok {
					return
				}
			}
		}
	}()
	return func() {
		once.Do(func() {
			close(stop)
			_ = w.Close()
		})
	}, nil
}
