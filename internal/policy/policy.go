// Package policy implements the deny-by-default egress rule engine.
//
// A Set is immutable once built: it is swapped atomically on reload so that a
// failed reload never leaves the proxy without rules (fail-closed, D5).
package policy

import (
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
)

// Rule is a single allow rule. All fields are ANDed; empty fields mean "any"
// except Ports, where empty means "the configured CONNECT ports" (443 by
// default) so that an omitted ports list can never widen the surface.
type Rule struct {
	Domains []string `json:"domains"`
	Ports   []int    `json:"ports"`
	Methods []string `json:"methods"`
}

// Agent is one identity provisioned to a sandbox.
type Agent struct {
	Name  string `json:"name"`
	Token string `json:"token"`
	Rules []Rule `json:"rules"`
}

// Set is the whole policy document.
type Set struct {
	Agents []Agent `json:"agents"`
}

// AgentByToken resolves the write-only token presented by the sandbox.
func (s *Set) AgentByToken(tok string) (*Agent, bool) {
	if tok == "" {
		return nil, false
	}
	for i := range s.Agents {
		if subtleCompare(s.Agents[i].Token, tok) {
			return &s.Agents[i], true
		}
	}
	return nil, false
}

// subtleCompare is a constant-time string comparison for tokens.
func subtleCompare(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	var v byte
	for i := 0; i < len(a); i++ {
		v |= a[i] ^ b[i]
	}
	return v == 0
}

// Match returns the first rule allowing host:port:method for agent.
func (s *Set) Match(agent *Agent, host string, port int, method string) (*Rule, bool) {
	if agent == nil {
		return nil, false
	}
	host = normalizeHost(host)
	method = strings.ToUpper(method)
	for i := range agent.Rules {
		r := &agent.Rules[i]
		if !matchAnyDomain(r.Domains, host) {
			continue
		}
		if !matchPort(r.Ports, port) {
			continue
		}
		// CONNECT is the tunnel setup, not an application method: the real
		// method is checked on the decrypted request. Requiring a method match
		// here would make every rule unusable.
		if method != "CONNECT" && !matchMethod(r.Methods, method) {
			continue
		}
		return r, true
	}
	return nil, false
}

func normalizeHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if i := strings.LastIndex(h, ":"); i >= 0 && !strings.Contains(h, "]") {
		// strip a trailing :port that survived CONNECT parsing
		if _, err := strconv.Atoi(h[i+1:]); err == nil {
			h = h[:i]
		}
	}
	return strings.TrimSuffix(h, ".")
}

func matchAnyDomain(domains []string, host string) bool {
	for _, d := range domains {
		d = normalizeHost(d)
		switch {
		case d == "":
			continue
		case strings.HasPrefix(d, "*."):
			suffix := d[1:] // ".example.com"
			if host != strings.TrimPrefix(suffix, ".") && strings.HasSuffix(host, suffix) {
				return true
			}
		case d == host:
			return true
		}
	}
	return false
}

func matchPort(ports []int, port int) bool {
	if len(ports) == 0 {
		return port == 443
	}
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

func matchMethod(methods []string, method string) bool {
	if len(methods) == 0 {
		return true
	}
	for _, m := range methods {
		if strings.EqualFold(m, method) {
			return true
		}
	}
	return false
}

// Validate reports structural problems. It is called on load so that a broken
// policy is rejected before it is ever swapped in.
func (s *Set) Validate() error {
	seen := map[string]bool{}
	for _, a := range s.Agents {
		if a.Name == "" {
			return fmt.Errorf("agent with empty name")
		}
		if a.Token == "" {
			return fmt.Errorf("agent %q has empty token", a.Name)
		}
		if seen[a.Token] {
			return fmt.Errorf("duplicate token for agent %q", a.Name)
		}
		seen[a.Token] = true
		if len(a.Rules) == 0 {
			return fmt.Errorf("agent %q has no rules (deny-by-default would block everything)", a.Name)
		}
		for _, r := range a.Rules {
			if len(r.Domains) == 0 {
				return fmt.Errorf("agent %q has a rule with no domains", a.Name)
			}
			for _, d := range r.Domains {
				if strings.TrimSpace(d) == "" {
					return fmt.Errorf("agent %q has an empty domain", a.Name)
				}
				if strings.Contains(d, "://") || strings.Contains(d, "/") {
					return fmt.Errorf("agent %q domain %q must be a bare host or *.suffix", a.Name, d)
				}
			}
			for _, p := range r.Ports {
				if p <= 0 || p > 65535 {
					return fmt.Errorf("agent %q has invalid port %d", a.Name, p)
				}
			}
			for _, m := range r.Methods {
				if m == "" {
					return fmt.Errorf("agent %q has an empty method", a.Name)
				}
			}
		}
	}
	return nil
}

// sortedDomains is a helper used by the admin API to render stable output.
func sortedDomains(r *Rule) []string {
	out := append([]string(nil), r.Domains...)
	sort.Strings(out)
	return out
}

// String renders a rule for audit logs (never contains secrets).
func (r *Rule) String() string {
	if r == nil {
		return ""
	}
	ports := make([]string, 0, len(r.Ports))
	for _, p := range r.Ports {
		ports = append(ports, fmt.Sprintf("%d", p))
	}
	methods := append([]string(nil), r.Methods...)
	if len(methods) == 0 {
		methods = []string{"*"}
	}
	return fmt.Sprintf("domains=%s ports=%s methods=%s",
		strings.Join(sortedDomains(r), ","),
		strings.Join(ports, ","),
		strings.Join(methods, ","))
}

// isIPLiteral reports whether host is an IP address, used by the dialer and
// the tests.
func isIPLiteral(host string) bool { return net.ParseIP(host) != nil }