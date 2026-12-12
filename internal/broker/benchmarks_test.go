package broker

import (
	"context"
	"fmt"
	"net/http"
	"testing"
)

func benchBroker(b *testing.B) *Broker {
	b.Helper()
	br, err := New([]Binding{{
		ID: "gh", Agent: "agent-a", Host: "api.github.com", Path: `/.*`,
		Methods: []string{"GET", "POST"}, Header: "Authorization",
		Placeholder: PlaceholderPrefix + "gh", SecretID: "gh_token",
	}}, staticProvider{"gh_token": "s3cr3t-value-with-symbols+/="})
	if err != nil {
		b.Fatalf("New: %v", err)
	}
	return br
}

func BenchmarkApplyHeaderSubstitution(b *testing.B) {
	br := benchBroker(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h := http.Header{"Authorization": []string{"Bearer " + PlaceholderPrefix + "gh"}}
		out, _, _, err := br.Apply(ctx, "agent-a", "GET", "api.github.com", "/user", "", h, nil)
		if err != nil || !out.Substituted {
			b.Fatalf("Apply: out=%+v err=%v", out, err)
		}
	}
}

func BenchmarkApplyNoPlaceholder(b *testing.B) {
	br := benchBroker(b)
	ctx := context.Background()
	h := http.Header{"Authorization": []string{"Bearer real-token"}, "User-Agent": []string{"bench/1.0"}}
	body := []byte(`{"hello":"world"}`)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, _, _, err := br.Apply(ctx, "agent-a", "GET", "api.github.com", "/user", "x=1", h, body)
		if err != nil || out.Found {
			b.Fatalf("Apply: out=%+v err=%v", out, err)
		}
	}
}

func BenchmarkApplyQueryAndBodySubstitution(b *testing.B) {
	br := benchBroker(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h := http.Header{}
		q := "token=" + PlaceholderPrefix + "gh"
		body := []byte(`{"k":"` + PlaceholderPrefix + `gh"}`)
		out, nq, nb, err := br.Apply(ctx, "agent-a", "GET", "api.github.com", "/x", q, h, body)
		if err != nil || !out.Substituted || nq == q || string(nb) == string(body) {
			b.Fatalf("Apply: out=%+v err=%v nq=%q nb=%q", out, err, nq, nb)
		}
	}
}

func BenchmarkApplyDeniedWrongHost(b *testing.B) {
	br := benchBroker(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h := http.Header{"Authorization": []string{"Bearer " + PlaceholderPrefix + "gh"}}
		out, _, _, err := br.Apply(ctx, "agent-a", "GET", "evil.example.com", "/collect", "", h, nil)
		if err != nil || !out.Denied {
			b.Fatalf("Apply: out=%+v err=%v", out, err)
		}
	}
}

func BenchmarkApplyEncodedQuery(b *testing.B) {
	br := benchBroker(b)
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h := http.Header{}
		q := "token=EGRESS%5FPHC%5Fgh"
		out, _, _, err := br.Apply(ctx, "agent-a", "GET", "api.github.com", "/x", q, h, nil)
		if err != nil || !out.Substituted {
			b.Fatalf("Apply: out=%+v err=%v", out, err)
		}
	}
}

func BenchmarkContainsPlaceholderPlainMiss(b *testing.B) {
	s := "Bearer a-very-long-real-token-value-without-any-placeholder-1234567890"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if containsPlaceholder(s, PlaceholderPrefix+"gh") {
			b.Fatal("unexpected hit")
		}
	}
}

func BenchmarkContainsPlaceholderPlainHit(b *testing.B) {
	s := "Bearer " + PlaceholderPrefix + "gh"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !containsPlaceholder(s, PlaceholderPrefix+"gh") {
			b.Fatal("expected hit")
		}
	}
}

func BenchmarkContainsPlaceholderEncodedMiss(b *testing.B) {
	// Contains '%' and '&'-free value that forces the encoded/decode fallbacks.
	s := "q=a%20b%2Bchammer&x=hello-world-1234"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if containsPlaceholder(s, PlaceholderPrefix+"gh") {
			b.Fatal("unexpected hit")
		}
	}
}

func BenchmarkContainsPlaceholderLargeBody(b *testing.B) {
	body := make([]byte, 64<<10)
	for i := range body {
		body[i] = 'a' + byte(i%26)
	}
	s := string(body)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if containsPlaceholder(s, PlaceholderPrefix+"gh") {
			b.Fatal("unexpected hit")
		}
	}
}

func BenchmarkPercentAwareRegexpCompile(b *testing.B) {
	ph := PlaceholderPrefix + "gh"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if percentAwareRegexp(ph) == nil {
			b.Fatal("nil regexp")
		}
	}
}

func BenchmarkReplacePlaceholderRaw(b *testing.B) {
	s := "Bearer " + PlaceholderPrefix + "gh"
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = replacePlaceholderRaw(s, PlaceholderPrefix+"gh", "s3cr3t")
	}
}

// BenchmarkApplyManyBindingsNoPlaceholder: scan cost grows with bindings/agent.
func BenchmarkApplyManyBindingsNoPlaceholder(b *testing.B) {
	bindings := make([]Binding, 0, 20)
	for i := 0; i < 20; i++ {
		bindings = append(bindings, Binding{
			ID: fmt.Sprintf("b%d", i), Agent: "agent-a", Host: "api.github.com", Path: `/.*`,
			Methods: []string{"GET"}, Placeholder: fmt.Sprintf("%sb%d", PlaceholderPrefix, i),
			SecretID: "gh_token",
		})
	}
	br, err := New(bindings, staticProvider{"gh_token": "s3cr3t"})
	if err != nil {
		b.Fatal(err)
	}
	ctx := context.Background()
	h := http.Header{"Authorization": []string{"Bearer real-token"}}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out, _, _, err := br.Apply(ctx, "agent-a", "GET", "api.github.com", "/user", "x=1", h, []byte(`{"a":1}`))
		if err != nil || out.Found {
			b.Fatalf("out=%+v err=%v", out, err)
		}
	}
}
