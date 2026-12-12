package audit

import (
	"io"
	"testing"
	"time"
)

func newTestLogger(cfg DetectConfig) *Logger {
	l := New(io.Discard)
	l.SetDetection(cfg)
	return l
}

func TestDetectBurst(t *testing.T) {
	l := newTestLogger(DetectConfig{BurstWindow: Duration{time.Minute}, BurstLimit: 3})
	for i := 0; i < 3; i++ {
		l.Log(Entry{Agent: "a", Verdict: "allow", Host: "api.github.com"})
	}
	if got := len(l.Alerts()); got != 0 {
		t.Fatalf("alerts before limit = %d, want 0", got)
	}
	l.Log(Entry{Agent: "a", Verdict: "allow", Host: "api.github.com"})
	a := l.Alerts()
	if len(a) != 1 || a[0].Kind != "burst" {
		t.Fatalf("alerts = %+v, want one burst", a)
	}
}

func TestDetectLargeUpload(t *testing.T) {
	l := newTestLogger(DetectConfig{LargeBodyBytes: 1024, BurstLimit: 0})
	l.Log(Entry{Agent: "a", Verdict: "allow", Host: "example.com", ReqBytes: 4096, RespBytes: 4096})
	a := l.Alerts()
	if len(a) != 1 || a[0].Kind != "large_upload" {
		t.Fatalf("alerts = %+v, want large_upload", a)
	}
}

func TestDetectUploadRatio(t *testing.T) {
	l := newTestLogger(DetectConfig{UploadRatioThreshold: 10, BurstLimit: 0})
	l.Log(Entry{Agent: "a", Verdict: "allow", Host: "example.com", ReqBytes: 100000, RespBytes: 100})
	a := l.Alerts()
	if len(a) != 1 || a[0].Kind != "upload_ratio" {
		t.Fatalf("alerts = %+v, want upload_ratio", a)
	}
}

func TestDetectSuspiciousDestination(t *testing.T) {
	l := newTestLogger(DetectConfig{BurstLimit: 0})
	for _, host := range []string{"pastebin.com", "x.webhook.site", "evil.ngrok-free.app"} {
		l.Log(Entry{Agent: "a", Verdict: "allow", Host: host})
	}
	if got := len(l.Alerts()); got != 3 {
		t.Fatalf("alerts = %d, want 3", got)
	}
	l.Log(Entry{Agent: "a", Verdict: "allow", Host: "api.github.com"})
	if got := len(l.Alerts()); got != 3 {
		t.Fatalf("github must not alert, got %d", got)
	}
}

func TestRingIsBounded(t *testing.T) {
	l := New(io.Discard)
	l.ringMax = 5
	for i := 0; i < 10; i++ {
		l.Log(Entry{Agent: "a", Verdict: "allow"})
	}
	if got := len(l.Recent()); got != 5 {
		t.Fatalf("ring size = %d, want 5", got)
	}
}
