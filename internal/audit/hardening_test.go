package audit

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// --- helpers ---------------------------------------------------------------

func readPersistedLines(t *testing.T, path string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read persisted file: %v", err)
	}
	var lines []map[string]any
	for _, ln := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(ln), &m); err != nil {
			t.Fatalf("line is not JSON: %v\n%s", err, ln)
		}
		lines = append(lines, m)
	}
	return lines
}

func boolPtrE(v bool) *bool { return &v }

// --- P1-13 hardening tests -----------------------------------------------

func TestPersistHashChainValidAndMonotone(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l := New(io.Discard)
	defer l.Close()
	if err := l.EnablePersistence(path, 0, 0, true); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	for i := 0; i < 3; i++ {
		l.Log(Entry{Agent: "a", Verdict: "deny_no_rule", Host: "h.example.com"})
	}
	l.Log(Entry{Agent: "a", Verdict: "allow", Host: "ok.example.com"})

	lines := readPersistedLines(t, path)
	if len(lines) != 4 {
		t.Fatalf("persisted lines = %d, want 4: %v", len(lines), lines)
	}
	for i, m := range lines {
		seq, _ := m["seq"].(float64)
		if int64(seq) != int64(i+1) {
			t.Fatalf("line %d seq = %v, want %d (monotone from 1)", i, m["seq"], i+1)
		}
		if _, ok := m["prev_hash"]; !ok {
			t.Fatalf("line %d missing prev_hash", i)
		}
		if h, _ := m["hash"].(string); len(h) != 64 {
			t.Fatalf("line %d hash = %q, want 64 hex chars", i, h)
		}
		if i > 0 && m["prev_hash"] != lines[i-1]["hash"] {
			t.Fatalf("line %d prev_hash does not chain to previous hash", i)
		}
	}
	ok, err := VerifyPersistedChain(path)
	if err != nil {
		t.Fatalf("VerifyPersistedChain err: %v", err)
	}
	if !ok {
		t.Fatal("VerifyPersistedChain = false on an untouched chain, want true")
	}
	// First line must chain from the genesis hash of the empty string.
	const genesis = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if lines[0]["prev_hash"] != genesis {
		t.Fatalf("first prev_hash = %v, want genesis %s", lines[0]["prev_hash"], genesis)
	}
}

func TestPersistChainTamperDetected(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l := New(io.Discard)
	defer l.Close()
	if err := l.EnablePersistence(path, 0, 0, false); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	l.Log(Entry{Agent: "a", Verdict: "deny_no_rule", Host: "one.example.com"})
	l.Log(Entry{Agent: "a", Verdict: "deny_no_rule", Host: "two.example.com"})
	l.Close()

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	tampered := strings.Replace(string(data), "two.example.com", "evil.example.com", 1)
	if tampered == string(data) {
		t.Fatal("tamper replacement had no effect")
	}
	if err := os.WriteFile(path, []byte(tampered), 0o600); err != nil {
		t.Fatalf("rewrite: %v", err)
	}
	ok, err := VerifyPersistedChain(path)
	if err != nil {
		t.Fatalf("VerifyPersistedChain err: %v", err)
	}
	if ok {
		t.Fatal("VerifyPersistedChain = true on a tampered line, want false")
	}
}

func TestPersistChainResumesAcrossLifetimes(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")

	l1 := New(io.Discard)
	if err := l1.EnablePersistence(path, 0, 0, false); err != nil {
		t.Fatalf("EnablePersistence #1: %v", err)
	}
	l1.Log(Entry{Agent: "a", Verdict: "deny_no_rule", Host: "first.example.com"})
	l1.Close()

	l2 := New(io.Discard)
	defer l2.Close()
	if err := l2.EnablePersistence(path, 0, 0, false); err != nil {
		t.Fatalf("EnablePersistence #2: %v", err)
	}
	l2.Log(Entry{Agent: "a", Verdict: "deny_no_rule", Host: "second.example.com"})

	lines := readPersistedLines(t, path)
	if len(lines) != 2 {
		t.Fatalf("lines = %d, want 2 (resume must append, not truncate)", len(lines))
	}
	if lines[1]["prev_hash"] != lines[0]["hash"] {
		t.Fatalf("resumed line does not chain: prev=%v want %v", lines[1]["prev_hash"], lines[0]["hash"])
	}
	if seq, _ := lines[1]["seq"].(float64); int64(seq) != 2 {
		t.Fatalf("resumed seq = %v, want 2", lines[1]["seq"])
	}
	if ok, err := VerifyPersistedChain(path); err != nil || !ok {
		t.Fatalf("VerifyPersistedChain resumed = %v, %v; want true, nil", ok, err)
	}
}

func TestAlertsPersistedWhenPersistenceEnabled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	var buf bytes.Buffer
	l := New(&buf)
	defer l.Close()
	l.SetDetection(DetectConfig{
		BurstWindow: Duration{time.Minute}, BurstLimit: 2,
		LargeBodyBytes: 1 << 30, UploadRatioThreshold: 1 << 30,
		SuspiciousTLDs: []string{"pastebin.com"},
	})
	if err := l.EnablePersistence(path, 0, 0, false); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	l.Log(Entry{Agent: "a", Verdict: "allow", Host: "pastebin.com"})

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	s := string(data)
	if !strings.Contains(s, `"type":"alert"`) {
		t.Fatalf("alert not persisted with type=alert: %s", s)
	}
	if !strings.Contains(s, "suspicious_destination") {
		t.Fatalf("persisted alert missing kind: %s", s)
	}
	if ok, err := VerifyPersistedChain(path); err != nil || !ok {
		t.Fatalf("chain with alert lines = %v, %v; want true, nil", ok, err)
	}
}

func TestPersistFileModeTightenedTo0600(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows does not expose POSIX permission bits reliably; the 0600 tightening is exercised on Unix only")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(path, []byte(""), 0o644); err != nil {
		t.Fatalf("pre-create: %v", err)
	}
	l := New(io.Discard)
	defer l.Close()
	if err := l.EnablePersistence(path, 0, 0, false); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("mode after EnablePersistence = %o, want 600 (pre-existing 0644 must be tightened)", perm)
	}
}

func TestPathMaskedToFirstSegment(t *testing.T) {
	var buf bytes.Buffer
	l := New(&buf)
	l.Log(Entry{Agent: "a", Verdict: "allow", Host: "api.github.com", Path: "/repos/teo/egressguard/secret-token-path"})
	got := l.Recent()
	if len(got) != 1 {
		t.Fatalf("ring entries = %d, want 1", len(got))
	}
	if got[0].Path != "/repos/…" {
		t.Fatalf("masked ring path = %q, want %q", got[0].Path, "/repos/…")
	}
	if strings.Contains(buf.String(), "secret-token-path") || strings.Contains(buf.String(), "/repos/teo") {
		t.Fatalf("stdout line leaked path segments beyond the first: %s", buf.String())
	}
	// Single segment stays as-is (no truncation marker needed).
	l.Log(Entry{Agent: "a", Verdict: "allow", Host: "api.github.com", Path: "/x"})
	if p := l.Recent()[1].Path; p != "/x" {
		t.Fatalf("single-segment path = %q, want /x unchanged", p)
	}
}

func TestUploadRatioIgnoredBelow64KiB(t *testing.T) {
	l := newTestLogger(DetectConfig{
		UploadRatioThreshold: 10, BurstEnabled: boolPtrE(false),
		LargeBodyBytes: 1 << 30, SuspiciousTLDs: []string{"never.invalid"},
	})
	// Tiny upload with a huge ratio: must NOT alert (noise on small requests).
	l.Log(Entry{Agent: "a", Verdict: "allow", Host: "example.com", ReqBytes: 1024, RespBytes: 1})
	if got := len(l.Alerts()); got != 0 {
		t.Fatalf("upload_ratio fired below 64KiB: %d alerts", got)
	}
	// Same ratio above the floor: must alert.
	l.Log(Entry{Agent: "a", Verdict: "allow", Host: "example.com", ReqBytes: 100000, RespBytes: 100})
	if got := len(l.Alerts()); got != 1 || l.Alerts()[0].Kind != "upload_ratio" {
		t.Fatalf("upload_ratio above floor: %+v", l.Alerts())
	}
}

func TestBurstDisabledExplicitly(t *testing.T) {
	l := newTestLogger(DetectConfig{
		BurstWindow: Duration{time.Minute}, BurstLimit: 2, BurstEnabled: boolPtrE(false),
		LargeBodyBytes: 1 << 30, UploadRatioThreshold: 1 << 30,
	})
	for i := 0; i < 10; i++ {
		l.Log(Entry{Agent: "a", Verdict: "allow", Host: "api.github.com"})
	}
	if got := len(l.Alerts()); got != 0 {
		t.Fatalf("burst disabled but got %d alerts", got)
	}
}

func TestUploadRatioDisabledExplicitly(t *testing.T) {
	l := newTestLogger(DetectConfig{
		UploadRatioThreshold: 10, UploadRatioEnabled: boolPtrE(false),
		BurstEnabled: boolPtrE(false), LargeBodyBytes: 1 << 30,
	})
	l.Log(Entry{Agent: "a", Verdict: "allow", Host: "example.com", ReqBytes: 1 << 20, RespBytes: 1})
	if got := len(l.Alerts()); got != 0 {
		t.Fatalf("upload_ratio disabled but got %d alerts", got)
	}
}

func TestSetDetectionKeepsBurstHistory(t *testing.T) {
	l := New(io.Discard)
	l.SetDetection(DetectConfig{
		BurstWindow: Duration{time.Minute}, BurstLimit: 3,
		LargeBodyBytes: 1 << 30, UploadRatioThreshold: 1 << 30,
	})
	for i := 0; i < 3; i++ {
		l.Log(Entry{Agent: "a", Verdict: "allow", Host: "api.github.com"})
	}
	if got := len(l.Alerts()); got != 0 {
		t.Fatalf("alerts before reload = %d, want 0", got)
	}
	// Reload with the same thresholds: history must survive, so the 4th
	// request crosses the limit. (Pre-fix: burst map was wiped on reload.)
	l.SetDetection(DetectConfig{
		BurstWindow: Duration{time.Minute}, BurstLimit: 3,
		LargeBodyBytes: 1 << 30, UploadRatioThreshold: 1 << 30,
	})
	l.Log(Entry{Agent: "a", Verdict: "allow", Host: "api.github.com"})
	if got := len(l.Alerts()); got != 1 {
		t.Fatalf("alerts after reload + 4th request = %d, want 1 (history preserved)", got)
	}
}

func TestStrictPersistenceCounter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	var buf bytes.Buffer
	l := New(&buf)
	l.SetStrictPersistence(true)
	if err := l.EnablePersistence(path, 0, 0, false); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	// Break the underlying handle, then keep logging deny entries.
	l.mu.Lock()
	_ = l.persistFH.Close()
	l.mu.Unlock()

	l.Log(Entry{Agent: "a", Verdict: "deny_no_rule"})
	l.Log(Entry{Agent: "a", Verdict: "deny_no_rule"})
	if got := l.PersistenceFailures(); got < 2 {
		t.Fatalf("PersistenceFailures = %d, want >= 2 (strict mode counts every failed write)", got)
	}
	if !strings.Contains(buf.String(), "fail_closed") {
		t.Fatalf("strict failures must still surface a fail_closed line: %q", buf.String())
	}
	// Log must never panic even in strict mode.
	l.Log(Entry{Agent: "a", Verdict: "deny_no_rule"})
}
