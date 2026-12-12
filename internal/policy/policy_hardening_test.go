package policy

import "testing"

func TestMatchWildcardRequiresLabel(t *testing.T) {
	s := &Set{Agents: []Agent{{Name: "a", Token: "t", Rules: []Rule{
		{Domains: []string{"*.example.com"}, Ports: []int{443}},
	}}}}
	ag := &s.Agents[0]
	cases := []struct {
		host string
		want bool
	}{
		{"api.example.com", true},
		{"a.b.example.com", true}, // multi-level explicitly allowed (documented)
		{".example.com", false},
		{"example.com", false},
		{"API.EXAMPLE.COM.", true},
	}
	for _, c := range cases {
		if _, ok := s.Match(ag, c.host, 443, "GET"); ok != c.want {
			t.Errorf("host %q ok=%v want %v", c.host, ok, c.want)
		}
	}
}

func TestValidateRejectsBadDomains(t *testing.T) {
	for _, d := range []string{"*", "*.", ".example.com", "example.com:9999", "exa mple.com", "a..b.com"} {
		s := &Set{Agents: []Agent{{Name: "a", Token: "t", Rules: []Rule{{Domains: []string{d}}}}}}
		if err := s.Validate(); err == nil {
			t.Errorf("domain %q must be rejected", d)
		}
	}
	for _, d := range []string{"example.com", "*.example.com", "2001:db8::1", "[2001:db8::1]"} {
		s := &Set{Agents: []Agent{{Name: "a", Token: "t", Rules: []Rule{{Domains: []string{d}}}}}}
		if err := s.Validate(); err != nil {
			t.Errorf("domain %q must be accepted: %v", d, err)
		}
	}
}

func TestNormalizeHostIPv6NotMangled(t *testing.T) {
	if got := normalizeHost("2001:db8::1"); got != "2001:db8::1" {
		t.Fatalf("normalizeHost mangled IPv6: %q", got)
	}
	if got := normalizeHost("2001:db8::2"); got != "2001:db8::2" {
		t.Fatalf("normalizeHost mangled IPv6: %q", got)
	}
	if normalizeHost("2001:db8::1") == normalizeHost("2001:db8::2") {
		t.Fatal("distinct IPv6 literals must not collide")
	}
	if got := normalizeHost("EXAMPLE.COM:443"); got != "example.com" {
		t.Fatalf("host:port strip = %q", got)
	}
}

func TestIPv6LiteralRuleMatchesExactly(t *testing.T) {
	s := &Set{Agents: []Agent{{Name: "a", Token: "t", Rules: []Rule{
		{Domains: []string{"2001:db8::1"}, Ports: []int{443}},
	}}}}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	ag := &s.Agents[0]
	if _, ok := s.Match(ag, "2001:db8::1", 443, "GET"); !ok {
		t.Fatal("exact IPv6 literal must match")
	}
	if _, ok := s.Match(ag, "2001:db8::2", 443, "GET"); ok {
		t.Fatal("neighbour IPv6 literal must not match")
	}
}
