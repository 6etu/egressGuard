// Package policy implements the deny-by-default egress rule engine.
//
// A Set is immutable once built: it is swapped atomically on reload so that a
// failed reload never leaves the proxy without rules (fail-closed, D5).
package policy

import (
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unsafe"
)

// agentNameRe is the single rule for agent identifiers (also used by certcache
// via ValidAgentName). It accepts the names used across configs/tests/compose
// (lowercase, digits, hyphen) and rejects "", "." and "..".
var agentNameRe = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// ValidAgentName reports whether name is a valid agent identifier.
func ValidAgentName(name string) bool { return agentNameRe.MatchString(name) }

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
	if tok == "" || s == nil {
		return nil, false
	}
	var found *Agent
	for i := range s.Agents {
		// Scan every agent (no early return) and compare fixed-length digests
		// so neither token length nor position leaks through timing.
		if subtleCompare(s.Agents[i].Token, tok) {
			found = &s.Agents[i]
		}
	}
	return found, found != nil
}

// AgentByName resolves an agent by its (non-secret) name.
func (s *Set) AgentByName(name string) (*Agent, bool) {
	if s == nil || name == "" {
		return nil, false
	}
	for i := range s.Agents {
		if s.Agents[i].Name == name {
			return &s.Agents[i], true
		}
	}
	return nil, false
}

// subtleCompare is a constant-time string comparison for tokens. Inputs are
// hashed to fixed-length digests first, so the comparison itself never
// short-circuits on differing lengths.
func subtleCompare(a, b string) bool {
	da := sha256.Sum256(unsafeStringBytes(a))
	db := sha256.Sum256(unsafeStringBytes(b))
	return subtle.ConstantTimeCompare(da[:], db[:]) == 1
}

// unsafeStringBytes returns the bytes of s without allocating a copy. The
// caller must not mutate the result and must not retain it beyond s's
// lifetime; sha256 hashing satisfies both (read-only, immediate).
func unsafeStringBytes(s string) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

// Match returns the first rule allowing host:port:method for agent.
func (s *Set) Match(agent *Agent, host string, port int, method string) (*Rule, bool) {
	if agent == nil {
		return nil, false
	}
	host = normalizeHost(host)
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

// isCanonicalHost reports whether h needs no normalisation at all: ASCII
// lowercase, no trailing dot, no brackets, no colon (port or IPv6 syntax),
// and not an IP literal (which the slow path would canonicalise via
// ParseAddr, e.g. collapsing leading zeros or unmapping). Any of those
// characters simply routes to the existing slow path unchanged.
func isCanonicalHost(h string) bool {
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c >= 0x80 || (c >= 'A' && c <= 'Z') || c == ':' || c == '[' || c == ']' {
			return false
		}
	}
	if len(h) > 0 && h[len(h)-1] == '.' {
		return false
	}
	// IP literals must stay on the slow path (canonicalisation); a host made
	// only of digits and dots (or hex digits/colons, already excluded) could
	// be an IPv4 literal, so defer to ParseAddr via the slow path.
	allDigitDot := true
	for i := 0; i < len(h); i++ {
		if (h[i] < '0' || h[i] > '9') && h[i] != '.' {
			allDigitDot = false
			break
		}
	}
	if allDigitDot {
		return false
	}
	return true
}

func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if h == "" {
		return ""
	}
	// Fast path: already lowercase ASCII host without port/brackets/trailing
	// dot and not an IP literal. strings.ToLower below allocates even when the
	// input is already lowercase; the hot path (CONNECT authority) is all
	// lowercase, so skip the allocation while preserving semantics exactly.
	if isCanonicalHost(h) {
		return h
	}
	h = strings.ToLower(h)
	if h == "" {
		return ""
	}
	// Canonicalise IP literals (incl. IPv6 zone-free forms) so textual
	// variants of the same address compare equal, and never let the
	// ":port" heuristic below mangle an IPv6 literal. The canonical form is
	// returned directly: re-trimming it could turn "::0" into "::" (a
	// different address), which FuzzNormalizeHost caught.
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().String()
	}
	if parsed, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return parsed.Unmap().String()
	}
	// Strip a trailing :port only when the whole value parses as host:port.
	// A bare IPv6 literal that failed to parse above (e.g. with a zone ID)
	// is returned untouched rather than truncated.
	// Loop to a fixed point: trimming a trailing dot can expose trailing
	// space ("0 ." -> "0 ") or a new IPv6 literal ("::0." -> "::0"), so a
	// single pass is not enough. Each pass re-canonicalises an IP literal
	// and returns it immediately: re-trimming a canonical IP could turn
	// "::0" into "::" (a different address), which FuzzNormalizeHost
	// caught. Convergence is proven by its idempotence assertion.
	for {
		prev := h
		h = strings.TrimSpace(h)
		if hh, _, err := net.SplitHostPort(h); err == nil {
			h = hh
		}
		for strings.HasSuffix(h, ".") {
			h = strings.TrimSuffix(h, ".")
		}
		if ip, err := netip.ParseAddr(h); err == nil {
			return ip.Unmap().String()
		}
		if ip, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			return ip.Unmap().String()
		}
		if h == prev {
			return h
		}
	}
}

func matchAnyDomain(domains []string, host string) bool {
	// host is already normalised by Match (normalizeHost). The former
	// ParseAddr re-canonicalisation here only mattered if a caller handed
	// Match an IPv6 host in a non-canonical form, but normalizeHost already
	// canonicalises IP literals, so this parse was redundant work on every
	// call. Domains are compared as normalised strings below.
	for _, d := range domains {
		d = normalizeHost(d)
		switch {
		case d == "":
			continue
		case strings.HasPrefix(d, "*."):
			suffix := d[1:] // ".example.com"
			if host == "" || host == strings.TrimPrefix(suffix, ".") {
				continue
			}
			if !strings.HasSuffix(host, suffix) {
				continue
			}
			prefix := strings.TrimSuffix(host, suffix)
			// Require at least one non-empty label before the suffix.
			if prefix == "" || strings.HasPrefix(prefix, ".") || strings.HasSuffix(prefix, ".") || strings.Contains(prefix, "..") {
				continue
			}
			return true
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
		// Methods are normalized to uppercase at load (Validate); compare
		// strictly so a lowercase or mixed-case request method is rejected.
		if m == method {
			return true
		}
	}
	return false
}

// Validate reports structural problems. It is called on load so that a broken
// policy is rejected before it is ever swapped in.
func (s *Set) Validate() error {
	seen := map[string]bool{}
	for i := range s.Agents {
		a := &s.Agents[i]
		if !ValidAgentName(a.Name) {
			return fmt.Errorf("agent name %q must match [a-z0-9-]{1,64} (no empty, dot or dot-dot)", a.Name)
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
		for j := range a.Rules {
			r := &a.Rules[j]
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
				if !validPolicyDomain(d) {
					return fmt.Errorf("agent %q domain %q must be a bare host or *.suffix with non-empty labels (no port, no lone *)", a.Name, d)
				}
			}
			for _, p := range r.Ports {
				if p <= 0 || p > 65535 {
					return fmt.Errorf("agent %q has invalid port %d", a.Name, p)
				}
			}
			for k := range r.Methods {
				if r.Methods[k] == "" {
					return fmt.Errorf("agent %q has an empty method", a.Name)
				}
				// Normalize at load; Match compares strictly afterwards.
				r.Methods[k] = strings.ToUpper(r.Methods[k])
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

// validPolicyDomain accepts a bare host or "*.suffix" for a rule. It rejects
// lone "*", ports, empty labels and over-long names so a malformed rule is
// refused at load instead of failing open at match time.
func validPolicyDomain(d string) bool {
	d = strings.TrimSpace(d)
	if d == "" || len(d) > 253 || strings.ContainsAny(d, " \t\r\n") {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(d), ".")
	if strings.HasPrefix(host, "*.") {
		host = host[2:]
		if host == "*" || strings.Contains(host, "*") {
			return false
		}
	} else if strings.Contains(host, "*") {
		return false
	}
	if host == "" || strings.HasPrefix(host, ".") {
		return false
	}
	// IPv6 literals are single hosts, never wildcards. Anything else with a
	// colon is a host:port smuggled into a domain and is refused.
	if strings.Contains(host, ":") {
		_, err := netip.ParseAddr(strings.Trim(host, "[]"))
		return err == nil
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
	}
	return true
}

// isIPLiteral reports whether host is an IP address, used by the dialer and
// the tests.
func isIPLiteral(host string) bool { return net.ParseIP(host) != nil }
