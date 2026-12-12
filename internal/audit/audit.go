// Package audit writes one structured JSON line per proxied request, keeps a
// bounded in-memory ring for the dashboard, and runs the exfiltration
// heuristics.
//
// Bodies are never stored: only a SHA-256 of the first maxBody bytes. Secrets
// and placeholders must never reach this package.
package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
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

// genesisHash is the prev_hash of the first persisted line of a chain:
// SHA-256 of the empty string. Every persisted file starts here.
var genesisHash = func() string {
	sum := sha256.Sum256(nil)
	return hex.EncodeToString(sum[:])
}()

// maskPath keeps only the first path segment (P1-13). Paths may leak tokens,
// object keys or tenant ids in later segments; the first segment is the
// useful debugging signal ("/repos/…", "/v2/…"). A single-segment path
// ("/x", "/", "") is returned unchanged. Checked against the existing test
// suite before choosing this policy: no test outside this package asserts
// on a full path, so first-segment masking is safe everywhere.
func maskPath(p string) string {
	if p == "" || p == "/" {
		return p
	}
	trimmed := strings.TrimPrefix(p, "/")
	seg, _, found := strings.Cut(trimmed, "/")
	if !found {
		return p
	}
	return "/" + seg + "/…"
}

// SetStrictPersistence enables strict audit-or-die semantics (P1-13).
//
// CONTRACT (read before wiring): Log() NEVER blocks, panics or returns an
// error — audit sits on the proxy hot path, so a slow/dead audit file must
// not stall or crash request handling. What strict mode changes is
// observability: in strict mode every failed persisted write increments the
// counter exposed by PersistenceFailures, on top of the fail_closed line
// already written to the main writer.
//
// The proxy-side wiring (fail closed / exit when PersistenceFailures grows)
// is the integrator's job: poll PersistenceFailures() and stop serving when
// it moves. Default (strict=false) preserves the historical behaviour:
// failures are logged to the writer only.
func (l *Logger) SetStrictPersistence(strict bool) {
	l.strictPersistence.Store(strict)
}

// PersistenceFailures returns the number of persisted-write failures observed
// in strict mode (0 when strict mode is off). The integrator polls it on
// reload/health checks to fail closed at the proxy level; see
// SetStrictPersistence.
func (l *Logger) PersistenceFailures() int64 {
	return l.persistFailures.Load()
}

// notePersistFailure records one persisted-write failure. In strict mode it
// increments the exposed counter; the fail_closed writer line is emitted by
// the caller (same pattern as the historical write-failure path).
func (l *Logger) notePersistFailure() {
	if l.strictPersistence.Load() {
		l.persistFailures.Add(1)
	}
}

type Logger struct {
	mu       sync.Mutex
	w        io.Writer
	ring     []Entry
	ringMax  int
	alerts   []Alert
	alertMax int
	detect   DetectConfig
	burst    map[string][]time.Time
	OnAlert  func(Alert)

	persistMu    sync.Mutex
	persistFH    *os.File
	persistFile  string
	persistMax   int64
	persistFiles int
	persistAllow bool
	persistSize  int64

	// Hash-chain state for the persisted JSONL file (P1-13). Guarded by
	// persistMu. persistSeq is the sequence number of the LAST line already
	// written (0 = none yet); persistPrevHash is its hash, or the genesis
	// hash when nothing has been written.
	persistSeq      int64
	persistPrevHash string

	// strictPersistence (P1-13): when true, every persisted-write failure
	// additionally increments persistFailures. Log never blocks or panics —
	// see SetStrictPersistence. Guarded by atomic ops so PersistenceFailures
	// can be read without taking mu.
	strictPersistence atomic.Bool
	persistFailures   atomic.Int64
}

// New builds a logger with the default detection thresholds.
func New(w io.Writer) *Logger {
	return &Logger{
		w:               w,
		ringMax:         defaultRingEntries,
		alertMax:        defaultRingAlerts,
		detect:          DefaultDetectConfig(),
		burst:           map[string][]time.Time{},
		persistPrevHash: genesisHash,
	}
}

// SetDetection replaces the heuristic thresholds (called on config reload).
// P1-13: the burst history is deliberately PRESERVED across reloads — only
// the thresholds change. Wiping the timestamps (the previous behaviour)
// blinded the burst heuristic after every config reload, exactly when an
// ongoing burst should still be visible.
func (l *Logger) SetDetection(c DetectConfig) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.detect = c.withDefaults()
	if l.burst == nil {
		l.burst = map[string][]time.Time{}
	}
}

// Log writes the entry, updates the ring and evaluates the heuristics.
func (l *Logger) Log(e Entry) {
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	// P1-13: mask the path before it reaches ANY sink (stdout, ring /
	// dashboard, persisted file). Only the first segment is kept; later
	// segments may carry tokens, object keys or tenant identifiers.
	// A single-segment path ("/x") is left untouched.
	e.Path = maskPath(e.Path)
	now := time.Now()

	l.mu.Lock()
	defer l.mu.Unlock()

	if b, err := json.Marshal(e); err == nil {
		_, _ = l.w.Write(append(b, '\n'))
	}
	if l.shouldPersist(e.Verdict) {
		l.persistEntry(e)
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
		// P1-13: alerts used to live only on stdout. When persistence is
		// enabled they are appended to the JSONL file too, chained like
		// request entries, so the durable trail is complete.
		if l.persistFH != nil {
			l.persistAlert(a)
		}
		if l.OnAlert != nil {
			l.OnAlert(a)
		}
	}
}

// EnablePersistence opens (or creates) the append-only JSONL audit file and
// activates persistence. maxBytes <= 0 and maxFiles <= 0 fall back to defaults.
// A failure to open the file is returned so the proxy can fail closed at boot.
//
// P1-13 hardening:
//   - a pre-existing file with more permissive mode than 0600 is tightened;
//   - the hash chain resumes from the last line of an existing file when it
//     is readable, so restarts stay verifiable end to end. When the tail
//     cannot be read (corrupt / legacy file) the chain restarts at genesis
//     and the fact is journaled to the writer.
func (l *Logger) EnablePersistence(path string, maxBytes int64, maxFiles int, allow bool) error {
	if path == "" {
		return nil
	}
	if maxBytes <= 0 {
		maxBytes = 16 << 20
	}
	if maxFiles <= 0 {
		maxFiles = 5
	}
	if dir := filepath.Dir(path); dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	fh, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	fi, err := fh.Stat()
	if err != nil {
		_ = fh.Close()
		return err
	}
	// Tighten a pre-existing file: OpenFile's 0600 only applies on create,
	// so a legacy 0644 file would otherwise stay world-readable.
	if perm := fi.Mode().Perm(); perm&0o077 != 0 {
		if err := fh.Chmod(0o600); err != nil {
			_ = fh.Close()
			return fmt.Errorf("tighten audit file mode: %w", err)
		}
	}
	seq, prevHash, resumeErr := resumeChain(path)
	l.mu.Lock()
	l.persistFH = fh
	l.persistFile = path
	l.persistMax = maxBytes
	l.persistFiles = maxFiles
	l.persistAllow = allow
	l.persistSize = fi.Size()
	l.persistSeq = seq
	l.persistPrevHash = prevHash
	l.mu.Unlock()
	if resumeErr != nil {
		// Chain could not be read: restarted at genesis (seq 0). Never
		// silent — operators must know the durable trail has a seam here.
		fmt.Fprintf(l.w, "{\"verdict\":\"fail_closed\",\"err\":\"audit persist chain resume failed, restarting at genesis: %q\"}\n", resumeErr.Error())
	}
	return nil
}

// Close flushes and closes the persistent audit file, if any. It is a no-op
// when persistence was never enabled. Tests and shutdown use it so Windows
// TempDir cleanup is not blocked by an open handle.
func (l *Logger) Close() {
	l.persistMu.Lock()
	defer l.persistMu.Unlock()
	if l.persistFH != nil {
		_ = l.persistFH.Sync()
		_ = l.persistFH.Close()
		l.persistFH = nil
	}
}

// shouldPersist reports whether a verdict is persisted. Callers hold l.mu.
func (l *Logger) shouldPersist(verdict string) bool {
	if l.persistFH == nil {
		return false
	}
	if strings.HasPrefix(verdict, "deny_") || verdict == "fail_closed" {
		return true
	}
	return l.persistAllow && verdict == "allow"
}

// shouldSync reports whether a persisted line must be fsynced before Log
// returns (P1-13). Policy: deny_* / fail_closed entry writes and ALL alert
// writes are synced; plain allow writes are buffered by the OS only. The
// sync cost is paid exactly where the durable record matters most, keeping
// the allow hot path free of per-request fsync.
func shouldSync(verdict string) bool {
	return verdict == "fail_closed" || strings.HasPrefix(verdict, "deny_")
}

// insertChainFields splices "seq", "prev_hash" and "hash" into a marshalled
// JSON object (which is exactly our persisted line sans suffix). The hash is
// SHA-256 of (prev_hash_bytes || line_without_hash_fields): prev_hash_bytes
// are the raw bytes decoded from the hex prev_hash, and the line is taken
// BEFORE the chain fields are inserted, so the hash is reproducible by any
// verifier that strips the three fields (see VerifyPersistedChain).
//
// json.Marshal of a struct appends fields in declaration order; here we
// instead take the marshalled entry bytes and append the chain fields just
// before the closing brace. The caller passes the entry WITHOUT type/seq/
// prev_hash/hash set (or resets them), i.e. the hash input is the plain
// entry JSON. seq and prev_hash are then recomputed over that same input.
func chainLine(payload []byte, seq int64, prevHash string) ([]byte, string) {
	prevBytes, err := hex.DecodeString(prevHash)
	if err != nil {
		prevBytes = []byte(prevHash)
	}
	h := sha256.New()
	h.Write(prevBytes)
	h.Write(payload)
	sum := hex.EncodeToString(h.Sum(nil))

	extra := fmt.Sprintf(`,"seq":%d,"prev_hash":%q,"hash":%q`, seq, prevHash, sum)
	line := make([]byte, 0, len(payload)+len(extra)+1)
	line = append(line, payload[:len(payload)-1]...) // strip closing '}'
	line = append(line, extra...)
	line = append(line, '}')
	return line, sum
}

// stripChainFields removes the "seq", "prev_hash" and "hash" fields from a
// persisted line, returning the exact payload bytes the hash was computed
// over plus the three chain values. The writer always appends the fields
// last, just before '}' (see chainLine), so the fast path is a plain cut at
// `,"seq":`. A line without that trailer (e.g. re-serialized by hand) falls
// back to a map round-trip, which reorders keys and therefore only ever
// verifies against lines our writer did not produce — verification then
// honestly fails instead of silently passing.
func stripChainFields(line []byte) ([]byte, int64, string, string, error) {
	marker := []byte(`,"seq":`)
	idx := bytes.LastIndex(line, marker)
	if idx < 0 {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(line, &m); err != nil {
			return nil, 0, "", "", err
		}
		seqRaw, hasSeq := m["seq"]
		prevRaw, hasPrev := m["prev_hash"]
		hashRaw, hasHash := m["hash"]
		if !hasSeq || !hasPrev || !hasHash {
			return nil, 0, "", "", fmt.Errorf("missing chain fields")
		}
		var seq int64
		var prev, sum string
		if err := json.Unmarshal(seqRaw, &seq); err != nil {
			return nil, 0, "", "", err
		}
		if err := json.Unmarshal(prevRaw, &prev); err != nil {
			return nil, 0, "", "", err
		}
		if err := json.Unmarshal(hashRaw, &sum); err != nil {
			return nil, 0, "", "", err
		}
		delete(m, "seq")
		delete(m, "prev_hash")
		delete(m, "hash")
		b, err := json.Marshal(m)
		if err != nil {
			return nil, 0, "", "", err
		}
		return b, seq, prev, sum, nil
	}
	// Trailer object: '{' + everything from the '"' at idx+1 to line end.
	trailerBytes := append([]byte{'{'}, line[idx+1:]...)
	var trailer struct {
		Seq      int64  `json:"seq"`
		PrevHash string `json:"prev_hash"`
		Hash     string `json:"hash"`
	}
	if err := json.Unmarshal(trailerBytes, &trailer); err != nil {
		return nil, 0, "", "", fmt.Errorf("chain trailer: %w", err)
	}
	// Payload = everything before the marker, plus the closing brace the
	// writer spliced the trailer in front of.
	payload := make([]byte, 0, idx+1)
	payload = append(payload, line[:idx]...)
	payload = append(payload, '}')
	return payload, trailer.Seq, trailer.PrevHash, trailer.Hash, nil
}

// VerifyPersistedChain re-reads a persisted JSONL audit file and verifies
// the hash chain (P1-13): for every line, seq must be exactly previous+1
// (starting at 1), prev_hash must equal the previous line's hash (genesis
// for the first), and hash must equal SHA-256(prev_hash_bytes ||
// line_without_chain_fields). Returns (true, nil) for a valid chain —
// including an empty file — and (false, nil) on any tamper or break.
// A read/parse error returns (false, err).
func VerifyPersistedChain(path string) (bool, error) {
	fh, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer func() { _ = fh.Close() }()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	prevHash := genesisHash
	var wantSeq int64 = 1
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		_, seq, prev, sum, err := stripChainFields(append([]byte(nil), line...))
		if err != nil {
			return false, fmt.Errorf("parse chain line: %w", err)
		}
		if seq != wantSeq {
			return false, nil
		}
		if prev != prevHash {
			return false, nil
		}
		payload, _, _, _, err := stripChainFields(append([]byte(nil), line...))
		if err != nil {
			return false, err
		}
		prevBytes, derr := hex.DecodeString(prev)
		if derr != nil {
			return false, fmt.Errorf("prev_hash not hex: %w", derr)
		}
		h := sha256.New()
		h.Write(prevBytes)
		h.Write(payload)
		if hex.EncodeToString(h.Sum(nil)) != sum {
			return false, nil
		}
		prevHash = sum
		wantSeq++
	}
	if err := sc.Err(); err != nil {
		return false, err
	}
	return true, nil
}

// resumeChain reads the last line of an existing persisted file and returns
// the (seq, hash) the next appended line must chain from. An empty or
// unreadable tail yields genesis state plus a non-nil error so the caller
// can journal the seam (see EnablePersistence). A missing file is NOT an
// error: genesis state, nil error.
func resumeChain(path string) (seq int64, prevHash string, err error) {
	fh, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, genesisHash, nil
		}
		return 0, genesisHash, err
	}
	defer func() { _ = fh.Close() }()
	sc := bufio.NewScanner(fh)
	sc.Buffer(make([]byte, 0, 64<<10), 16<<20)
	var last []byte
	for sc.Scan() {
		if b := bytes.TrimSpace(sc.Bytes()); len(b) > 0 {
			last = append([]byte(nil), b...)
		}
	}
	if err := sc.Err(); err != nil {
		return 0, genesisHash, err
	}
	if last == nil {
		return 0, genesisHash, nil
	}
	_, s, _, sum, perr := stripChainFields(last)
	if perr != nil {
		return 0, genesisHash, perr
	}
	return s, sum, nil
}

// persistEntry appends one masked entry to the JSONL file, rotating by size.
// Callers hold l.mu. A write error is logged as fail_closed to the main writer
// and never crashes the proxy.
//
// P1-13: the line is hash-chained (seq += 1, prev_hash, hash) and synced to
// disk for deny_*/fail_closed verdicts (see shouldSync).
func (l *Logger) persistEntry(e Entry) {
	payload, err := json.Marshal(e)
	if err != nil {
		return
	}

	l.persistMu.Lock()
	defer l.persistMu.Unlock()

	if l.persistFH == nil {
		return
	}
	seq := l.persistSeq + 1
	line, sum := chainLine(payload, seq, l.persistPrevHash)
	line = append(line, '\n')

	if l.persistMax > 0 && l.persistSize > 0 && l.persistSize+int64(len(line)) > l.persistMax {
		l.rotateLocked()
		if l.persistFH == nil {
			l.notePersistFailure()
			fmt.Fprintf(l.w, "{\"verdict\":\"fail_closed\",\"err\":\"audit persist rotation failed\"}\n")
			return
		}
		// Rotation starts a NEW file: the chain restarts at genesis in the
		// new file (seq already accounts for all previous lines? No —
		// rotateLocked resets seq/prevHash; recompute for the fresh file).
		seq = l.persistSeq + 1
		line, sum = chainLine(payload, seq, l.persistPrevHash)
		line = append(line, '\n')
	}
	n, err := l.persistFH.Write(line)
	if err != nil {
		l.notePersistFailure()
		fmt.Fprintf(l.w, "{\"verdict\":\"fail_closed\",\"err\":\"audit persist write failed: %q\"}\n", err.Error())
		return
	}
	if shouldSync(e.Verdict) {
		if err := l.persistFH.Sync(); err != nil {
			l.notePersistFailure()
			fmt.Fprintf(l.w, "{\"verdict\":\"fail_closed\",\"err\":\"audit persist sync failed: %q\"}\n", err.Error())
			// The bytes were written but not durable: do NOT advance the
			// chain on an unsynced line — the next line would chain from
			// a hash that may never reach disk. Return without updating.
			return
		}
	}
	l.persistSize += int64(n)
	l.persistSeq = seq
	l.persistPrevHash = sum
}

// persistAlert appends one alert to the persisted JSONL file (P1-13),
// chained exactly like request entries and tagged with "type":"alert" so a
// reader can tell the two line shapes apart. Alerts are always synced: they
// are security signals and rare compared to allow traffic. Callers hold l.mu
// (via Log); persistMu serializes the file/chain state.
func (l *Logger) persistAlert(a Alert) {
	a.Type = "alert"
	payload, err := json.Marshal(a)
	if err != nil {
		return
	}

	l.persistMu.Lock()
	defer l.persistMu.Unlock()

	if l.persistFH == nil {
		return
	}
	seq := l.persistSeq + 1
	line, sum := chainLine(payload, seq, l.persistPrevHash)
	line = append(line, '\n')

	if l.persistMax > 0 && l.persistSize > 0 && l.persistSize+int64(len(line)) > l.persistMax {
		l.rotateLocked()
		if l.persistFH == nil {
			l.notePersistFailure()
			fmt.Fprintf(l.w, "{\"verdict\":\"fail_closed\",\"err\":\"audit persist rotation failed\"}\n")
			return
		}
		seq = l.persistSeq + 1
		line, sum = chainLine(payload, seq, l.persistPrevHash)
		line = append(line, '\n')
	}
	n, err := l.persistFH.Write(line)
	if err != nil {
		l.notePersistFailure()
		fmt.Fprintf(l.w, "{\"verdict\":\"fail_closed\",\"err\":\"audit persist alert write failed: %q\"}\n", err.Error())
		return
	}
	if err := l.persistFH.Sync(); err != nil {
		l.notePersistFailure()
		fmt.Fprintf(l.w, "{\"verdict\":\"fail_closed\",\"err\":\"audit persist sync failed: %q\"}\n", err.Error())
		return
	}
	l.persistSize += int64(n)
	l.persistSeq = seq
	l.persistPrevHash = sum
}

// rotateLocked closes the current file, shifts backups and reopens a fresh file.
// Callers hold l.persistMu.
//
// P1-13: rename failures are no longer swallowed — a failed shift is
// journaled as fail_closed to the writer (and counted in strict mode), the
// same pattern as write failures. The hash chain restarts at genesis in the
// fresh file: each rotated file is its own verifiable chain.
func (l *Logger) rotateLocked() {
	if l.persistFH != nil {
		_ = l.persistFH.Close()
	}
	for i := l.persistFiles - 1; i >= 1; i-- {
		src := fmt.Sprintf("%s.%d", l.persistFile, i)
		dst := fmt.Sprintf("%s.%d", l.persistFile, i+1)
		if err := os.Rename(src, dst); err != nil && !os.IsNotExist(err) {
			l.notePersistFailure()
			fmt.Fprintf(l.w, "{\"verdict\":\"fail_closed\",\"err\":\"audit persist rotate rename failed: %q -> %q: %q\"}\n", src, dst, err.Error())
		}
	}
	if err := os.Rename(l.persistFile, l.persistFile+".1"); err != nil && !os.IsNotExist(err) {
		l.notePersistFailure()
		fmt.Fprintf(l.w, "{\"verdict\":\"fail_closed\",\"err\":\"audit persist rotate rename failed: %q: %q\"}\n", l.persistFile, err.Error())
	}
	fh, err := os.OpenFile(l.persistFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		l.persistFH = nil
		l.notePersistFailure()
		fmt.Fprintf(l.w, "{\"verdict\":\"fail_closed\",\"err\":\"audit persist reopen failed: %q\"}\n", err.Error())
		return
	}
	l.persistFH = fh
	l.persistSize = 0
	l.persistSeq = 0
	l.persistPrevHash = genesisHash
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
