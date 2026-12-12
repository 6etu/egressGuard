package policy

import "testing"

func benchPolicySet() (*Set, *Agent) {
	s := &Set{Agents: []Agent{
		{Name: "agent-a", Token: "token-a-placeholder-secret-0001", Rules: []Rule{
			{Domains: []string{"api.github.com"}, Ports: []int{443}, Methods: []string{"GET", "POST"}},
			{Domains: []string{"*.example.com"}, Ports: []int{443}, Methods: []string{"GET"}},
		}},
		{Name: "agent-b", Token: "token-b-placeholder-secret-0002", Rules: []Rule{
			{Domains: []string{"example.com"}, Ports: []int{443}},
		}},
		{Name: "agent-c", Token: "token-c-placeholder-secret-0003", Rules: []Rule{
			{Domains: []string{"registry.npmjs.org"}, Ports: []int{443}, Methods: []string{"GET"}},
		}},
	}}
	return s, &s.Agents[0]
}

func BenchmarkMatchSimpleHit(b *testing.B) {
	s, ag := benchPolicySet()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := s.Match(ag, "api.github.com", 443, "GET"); !ok {
			b.Fatal("expected match")
		}
	}
}

func BenchmarkMatchWildcardHit(b *testing.B) {
	s, ag := benchPolicySet()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := s.Match(ag, "sub.example.com", 443, "GET"); !ok {
			b.Fatal("expected wildcard match")
		}
	}
}

func BenchmarkMatchDeny(b *testing.B) {
	s, ag := benchPolicySet()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := s.Match(ag, "evil.example.net", 443, "GET"); ok {
			b.Fatal("expected deny")
		}
	}
}

func BenchmarkMatchCONNECT(b *testing.B) {
	s, ag := benchPolicySet()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := s.Match(ag, "api.github.com", 443, "CONNECT"); !ok {
			b.Fatal("expected CONNECT match")
		}
	}
}

func BenchmarkAgentByTokenHitLast(b *testing.B) {
	s, _ := benchPolicySet()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := s.AgentByToken("token-c-placeholder-secret-0003"); !ok {
			b.Fatal("expected agent")
		}
	}
}

func BenchmarkAgentByTokenMiss(b *testing.B) {
	s, _ := benchPolicySet()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := s.AgentByToken("token-not-present-secret-9999"); ok {
			b.Fatal("expected miss")
		}
	}
}

func BenchmarkAgentByName(b *testing.B) {
	s, _ := benchPolicySet()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, ok := s.AgentByName("agent-c"); !ok {
			b.Fatal("expected agent")
		}
	}
}

func BenchmarkValidAgentName(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !ValidAgentName("demo-agent") {
			b.Fatal("expected valid")
		}
	}
}

func BenchmarkNormalizeHost(b *testing.B) {
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = normalizeHost("Api.GitHub.COM.")
	}
}
