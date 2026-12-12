package policy

import (
	"strings"
	"testing"
)

func TestMatchMethodStrict(t *testing.T) {
	s := &Set{Agents: []Agent{{
		Name: "a", Token: "t",
		Rules: []Rule{{Domains: []string{"example.com"}, Ports: []int{443}, Methods: []string{"get"}}},
	}}}
	if err := s.Validate(); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	ag, ok := s.AgentByToken("t")
	if !ok {
		t.Fatal("agent not found")
	}
	cases := []struct {
		method string
		want   bool
	}{
		{"GET", true},
		{"get", false},
		{"Get", false},
	}
	for _, c := range cases {
		if _, ok := s.Match(ag, "example.com", 443, c.method); ok != c.want {
			t.Fatalf("Match(%q) = %v, want %v", c.method, ok, c.want)
		}
	}
}

func TestValidAgentName(t *testing.T) {
	valid := []string{"a", "b", "demo-agent", "other-agent", "broker-agent", "agent-a", "agent-b", "test-agent", "agent-r", "agent-c", "agent-s", "a0", "a-b-c"}
	for _, n := range valid {
		if !ValidAgentName(n) {
			t.Fatalf("ValidAgentName(%q) = false, want true", n)
		}
	}
	invalid := []string{"", ".", "..", "Demo-Agent", "a_b", "a b", "a/b", "a.b", strings.Repeat("a", 65)}
	for _, n := range invalid {
		if ValidAgentName(n) {
			t.Fatalf("ValidAgentName(%q) = true, want false", n)
		}
	}
}

func TestValidateRejectsBadAgentName(t *testing.T) {
	for _, n := range []string{"", ".", ".."} {
		s := &Set{Agents: []Agent{{Name: n, Token: "t", Rules: []Rule{{Domains: []string{"example.com"}}}}}}
		if err := s.Validate(); err == nil {
			t.Fatalf("Validate accepted agent name %q", n)
		}
	}
}
