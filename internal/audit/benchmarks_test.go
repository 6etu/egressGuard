package audit

import (
	"bytes"
	"io"
	"path/filepath"
	"testing"
)

func benchEntry(verdict string) Entry {
	return Entry{
		Agent: "agent-a", Method: "GET", Host: "api.github.com", Port: 443,
		Path: "/user/repos", QuerySHA256: "abc123", Status: 200,
		Verdict: verdict, ReqBytes: 123, RespBytes: 4567, DurationMS: 3,
	}
}

func BenchmarkLogAllowNoPersistence(b *testing.B) {
	l := New(io.Discard)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Log(benchEntry("allow"))
	}
}

func BenchmarkLogDenyNoPersistence(b *testing.B) {
	l := New(io.Discard)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Log(benchEntry("deny_no_rule"))
	}
}

func BenchmarkLogAllowWithPersistence(b *testing.B) {
	dir := b.TempDir()
	l := New(io.Discard)
	if err := l.EnablePersistence(filepath.Join(dir, "audit.jsonl"), 64<<20, 5, true); err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Log(benchEntry("allow"))
	}
}

func BenchmarkLogDenyWithPersistence(b *testing.B) {
	dir := b.TempDir()
	l := New(io.Discard)
	if err := l.EnablePersistence(filepath.Join(dir, "audit.jsonl"), 64<<20, 5, true); err != nil {
		b.Fatal(err)
	}
	defer l.Close()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Log(benchEntry("deny_no_rule"))
	}
}

// discardCountingWriter avoids io.Discard differences across Go versions.
type countingDiscard struct{ n int }

func (c *countingDiscard) Write(p []byte) (int, error) { c.n += len(p); return len(p), nil }

func BenchmarkLogAllowNoPersistenceBuffered(b *testing.B) {
	// Same code path as io.Discard but through a real Writer, to confirm
	// the writer is not the dominant cost.
	var buf bytes.Buffer
	buf.Grow(1 << 20)
	l := New(&buf)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		l.Log(benchEntry("allow"))
		if buf.Len() > 1<<20 {
			buf.Reset()
		}
	}
}

func BenchmarkMaskPath(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = maskPath("/user/repos/owner/repo/issues/1")
	}
}
