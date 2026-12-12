package proxy

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"testing"
)

func BenchmarkIsBlockedIPPublic(b *testing.B) {
	ip := net.ParseIP("93.184.216.34")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if isBlockedIP(ip) {
			b.Fatal("public IP must not be blocked")
		}
	}
}

func BenchmarkIsBlockedIPPrivate(b *testing.B) {
	ip := net.ParseIP("10.0.0.5")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !isBlockedIP(ip) {
			b.Fatal("private IP must be blocked")
		}
	}
}

func BenchmarkIsBlockedIPPublicV6(b *testing.B) {
	ip := net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if isBlockedIP(ip) {
			b.Fatal("public v6 must not be blocked")
		}
	}
}

func BenchmarkResolvePinnedLiteralPublic(b *testing.B) {
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ips, err := resolvePinned(ctx, "93.184.216.34", false)
		if err != nil || len(ips) != 1 {
			b.Fatalf("ips=%v err=%v", ips, err)
		}
	}
}

func BenchmarkResolvePinnedLiteralBlocked(b *testing.B) {
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := resolvePinned(ctx, "169.254.169.254", false); err == nil {
			b.Fatal("expected refusal")
		}
	}
}

func BenchmarkReadBodySmall(b *testing.B) {
	data := []byte(`{"hello":"world"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rc := io.NopCloser(bytes.NewReader(data))
		out, err := readBody(rc, 1<<20)
		if err != nil || len(out) != len(data) {
			b.Fatalf("out=%d err=%v", len(out), err)
		}
	}
}

func BenchmarkReadBody64KiB(b *testing.B) {
	data := make([]byte, 64<<10)
	for i := range data {
		data[i] = byte(i)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rc := io.NopCloser(bytes.NewReader(data))
		out, err := readBody(rc, 4<<20)
		if err != nil || len(out) != len(data) {
			b.Fatalf("out=%d err=%v", len(out), err)
		}
	}
}

func BenchmarkQuerySHA256(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = querySHA256("token=abc123&foo=bar&x=1")
	}
}

func BenchmarkSplitHostPort(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = splitHostPort("api.github.com:443", 443)
	}
}

func BenchmarkCopyHeaders(b *testing.B) {
	src := http.Header{
		"Authorization":   []string{"Bearer x"},
		"User-Agent":      []string{"bench/1.0"},
		"Accept":          []string{"application/json"},
		"Connection":      []string{"keep-alive, X-Debug"},
		"X-Debug":         []string{"1"},
		"X-Forwarded-For": []string{"1.2.3.4"},
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dst := http.Header{}
		copyHeaders(dst, src)
		if len(dst) == 0 {
			b.Fatal("empty")
		}
	}
}
