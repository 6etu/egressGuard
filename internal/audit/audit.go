// Package audit writes one structured JSON line per proxied request.
//
// Bodies are never stored: only a SHA-256 of the first maxBody bytes. Secrets
// and placeholders must never reach this package (redaction happens upstream by
// never putting them in the Entry).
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
	TS         string `json:"ts"`
	Agent      string `json:"agent,omitempty"`
	Method     string `json:"method,omitempty"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	Path       string `json:"path,omitempty"`
	ReqBytes   int64  `json:"req_bytes,omitempty"`
	RespBytes  int64  `json:"resp_bytes,omitempty"`
	Status     int    `json:"status,omitempty"`
	Verdict    string `json:"verdict"`
	Rule       string `json:"rule,omitempty"`
	Binding    string `json:"binding,omitempty"`
	Placeholder bool  `json:"placeholder,omitempty"`
	ReqSHA256  string `json:"req_sha256,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	Err        string `json:"err,omitempty"`
}

type Logger struct {
	mu sync.Mutex
	w  io.Writer
}

func New(w io.Writer) *Logger { return &Logger{w: w} }

func (l *Logger) Log(e Entry) {
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	b, err := json.Marshal(e)
	if err != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	_, _ = l.w.Write(append(b, '\n'))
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