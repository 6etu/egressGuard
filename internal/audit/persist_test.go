package audit

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersistWriteReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	var buf bytes.Buffer
	l := New(&buf)
	defer l.Close()
	if err := l.EnablePersistence(path, 0, 0, false); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	l.Log(Entry{Agent: "a", Host: "pastebin.com", Verdict: "deny_no_rule"})

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(data), "deny_no_rule") {
		t.Fatalf("persisted file missing deny_no_rule: %s", data)
	}
	// allow is not persisted unless persist_allow is set.
	l.Log(Entry{Agent: "a", Host: "example.com", Verdict: "allow"})
	data, _ = os.ReadFile(path)
	if strings.Contains(string(data), "example.com") {
		t.Fatalf("allow persisted without persist_allow: %s", data)
	}
}

func TestPersistRotation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l := New(io.Discard)
	defer l.Close()
	// Tiny max so the second entry triggers a rotation.
	if err := l.EnablePersistence(path, 10, 2, false); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	for i := 0; i < 5; i++ {
		l.Log(Entry{Agent: "a", Verdict: "deny_no_rule", Host: fmt.Sprintf("h%d", i)})
	}
	if _, err := os.Stat(path + ".1"); err != nil {
		t.Fatalf("expected a rotated backup %s.1: %v", path, err)
	}
}

func TestPersistNoSecretOrClearQuery(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	l := New(io.Discard)
	defer l.Close()
	if err := l.EnablePersistence(path, 0, 0, true); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	l.Log(Entry{
		Agent: "a", Host: "api.github.com", Path: "/x",
		QuerySHA256: "deadbeef", Verdict: "allow", Placeholder: true, Binding: "gh",
	})
	data, _ := os.ReadFile(path)
	s := string(data)
	if strings.Contains(s, "clear-query-value") || strings.Contains(s, "ghp_") {
		t.Fatalf("a secret or clear query leaked into the persisted log: %s", s)
	}
	if !strings.Contains(s, "query_sha256") {
		t.Fatalf("persisted line missing query_sha256: %s", s)
	}
	if !strings.Contains(s, "placeholder") {
		t.Fatalf("persisted line missing placeholder flag: %s", s)
	}
}

func TestPersistWriteFailureDoesNotCrash(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "audit.jsonl")
	var buf bytes.Buffer
	l := New(&buf)
	if err := l.EnablePersistence(path, 0, 0, false); err != nil {
		t.Fatalf("EnablePersistence: %v", err)
	}
	// Simulate a write failure by closing the file under the logger.
	l.mu.Lock()
	_ = l.persistFH.Close()
	l.mu.Unlock()

	l.Log(Entry{Agent: "a", Verdict: "deny_no_rule"}) // must not panic
	if !strings.Contains(buf.String(), "fail_closed") {
		t.Fatalf("expected a fail_closed line on write failure, got %q", buf.String())
	}
}
