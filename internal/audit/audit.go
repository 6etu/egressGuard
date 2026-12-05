// Package audit writes one structured JSON line per proxied request, keeps a
// bounded in-memory ring for the dashboard, and runs the exfiltration
// heuristics.
//
// Bodies are never stored: only a SHA-256 of the first maxBody bytes. Secrets
// and placeholders must never reach this package.
package audit

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"hash"
	"io"
	"sync"
	"time"
)

type Entry struct {
	TS          string `json:"ts"`
	Agent       string `json:"agent,omitempty"`
	Method      string `json:"method,omitempty"`
	Host        string `json:"host,omitempty"`
	Port        int    `json:"port,omitempty"`
	Path        string `json:"path,omitempty"`
	QuerySHA256 string `json:"query_sha256,omitempty"`
	ReqBytes    int64  `json:"req_bytes,omitempty"`
	RespBytes   int64  `json:"resp_bytes,omitempty"`
	Status      int    `json:"status,omitempty"`
	Verdict     string `json:"verdict"`
	Rule        string `json:"rule,omitempty"`
	Binding     string `json:"binding,omitempty"`
	Placeholder bool   `json:"placeholder,omitempty"`
	ReqSHA256   string `json:"req_sha256,omitempty"`
	DurationMS  int64  `json:"duration_ms,omitempty"`
	Err         string `json:"err,omitempty"`
}

const (
	defaultRingEntries = 500
	defaultRingAlerts  = 200
)

type Logger struct {
	mu      sync.Mutex
	w       io.Writer
	ring    []Entry
	ringMax int
	alerts  []Alert
	alertMax int
	detect  DetectConfig
	burst   map[string][]time.Time
	OnAlert func(Alert)
}

// New builds a logger with the default detection thresholds.
func New(w io.Writer) *Logger {
	return &Logger{
		w:        w,
		ringMax:  defaultRingEntries,
		alertMax: defaultRingAlerts,
		detect:   DefaultDetectConfig(),
		burst:    map[string][]time.Time{},
	}
}

// SetDetection replaces the heuristic thresholds (called on config reload).
func (l *Logger) SetDetection(c DetectConfig) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.detect = c.withDefaults()
	l.burst = map[string][]time.Time{}
}

// Log writes the entry, updates the ring and evaluates the heuristics.
func (l *Logger) Log(e Entry) {
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	now := time.Now()

	l.mu.Lock()
	defer l.mu.Unlock()

	if b, err := json.Marshal(e); err == nil {
		_, _ = l.w.Write(append(b, '\n'))
	}
	l.ring = append(l.ring, e)
	if len(l.ring) > l.ringMax {
		l.ring = l.ring[len(l.ring)-l.ringMax:]
	}
	for _, a := range l.detectAlerts(e, now) {
		l.alerts = append(l.alerts, a)
		if len(l.alerts) > l.alertMax {
			l.alerts = l.alerts[len(l.alerts)-l.alertMax:]
		}
		if b, err := json.Marshal(a); err == nil {
			_, _ = l.w.Write(append(b, '\n'))
		}
		if l.OnAlert != nil {
			l.OnAlert(a)
		}
	}
}

// Recent returns a copy of the request ring, newest last.
func (l *Logger) Recent() []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Entry, len(l.ring))
	copy(out, l.ring)
	return out
}

// Alerts returns a copy of the alert ring, newest last.
func (l *Logger) Alerts() []Alert {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Alert, len(l.alerts))
	copy(out, l.alerts)
	return out
}

// CountingBody hashes and counts what the upstream actually read, bounded by
// max bytes so a hostile body cannot grow the hash cost without limit.
type CountingBody struct {
	R      io.ReadCloser
	h      hash.Hash
	hashed int64
	max    int64
	N      int64
}

func NewCountingBody(r io.ReadCloser, max int64) *CountingBody {
	return &CountingBody{R: r, h: sha256.New(), max: max}
}

func (c *CountingBody) Read(p []byte) (int, error) {
	n, err := c.R.Read(p)
	if n > 0 {
		c.N += int64(n)
		if c.hashed < c.max {
			room := c.max - c.hashed
			if int64(n) <= room {
				_, _ = c.h.Write(p[:n])
				c.hashed += int64(n)
			} else {
				_, _ = c.h.Write(p[:room])
				c.hashed = c.max
			}
		}
	}
	return n, err
}

func (c *CountingBody) Close() error { return c.R.Close() }

// Sum returns the hex digest of the hashed prefix, or "" when nothing was read.
func (c *CountingBody) Sum() string {
	if c.hashed == 0 {
		return ""
	}
	return hex.EncodeToString(c.h.Sum(nil))
}