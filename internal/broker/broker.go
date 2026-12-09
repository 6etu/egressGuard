// Package broker implements credential brokering: the sandbox only ever holds
// a write-only placeholder, and the real secret is substituted by the proxy at
// the moment the request leaves, for one exact binding (agent + host + path +
// method). A placeholder seen anywhere else is denied, never forwarded.
package broker

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

// PlaceholderPrefix is mandatory so a placeholder can never collide with a
// legitimate credential value.
const PlaceholderPrefix = "EGRESS_PHC_"

// Binding maps one write-only placeholder to one destination and one secret.
type Binding struct {
	ID          string   `json:"id"`
	Agent       string   `json:"agent"`
	Host        string   `json:"host"`
	Path        string   `json:"path"`
	Methods     []string `json:"methods"`
	Header      string   `json:"header"`
	Placeholder string   `json:"placeholder"`
	SecretID    string   `json:"secret_id"`

	pathRe *regexp.Regexp
}

// Provider resolves a secret id to its plaintext. Implementations must fail
// closed (return an error) when the secret is unavailable.
type Provider interface {
	Get(ctx context.Context, id string) (string, error)
}

// FileProvider reads secrets from the encrypted vault.
type FileProvider struct {
	Vault *Vault
	Key   []byte
}

func (f *FileProvider) Get(_ context.Context, id string) (string, error) {
	return f.Vault.Get(f.Key, id)
}

// Broker holds the compiled bindings. It is immutable after New.
type Broker struct {
	mu       sync.RWMutex
	bindings []Binding
	byAgent  map[string]map[string]*Binding
	provider Provider
}

// ValidateBindings checks the document without a provider, so a broken broker
// configuration is rejected at config load time (fail-closed).
func ValidateBindings(bindings []Binding) error {
	ids := map[string]bool{}
	phs := map[string]bool{}
	for _, bd := range bindings {
		if bd.ID == "" {
			return fmt.Errorf("broker: binding with empty id")
		}
		if ids[bd.ID] {
			return fmt.Errorf("broker: duplicate binding id %q", bd.ID)
		}
		ids[bd.ID] = true
		if bd.Agent == "" || bd.Host == "" || bd.SecretID == "" {
			return fmt.Errorf("broker: binding %q needs agent, host and secret_id", bd.ID)
		}
		if !strings.HasPrefix(bd.Placeholder, PlaceholderPrefix) {
			return fmt.Errorf("broker: binding %q placeholder must start with %s", bd.ID, PlaceholderPrefix)
		}
		if phs[bd.Placeholder] {
			return fmt.Errorf("broker: duplicate placeholder for binding %q", bd.ID)
		}
		phs[bd.Placeholder] = true
		if _, err := regexp.Compile("^(?:" + bd.Path + ")$"); err != nil {
			return fmt.Errorf("broker: binding %q path: %w", bd.ID, err)
		}
	}
	return nil
}

// New compiles and validates the bindings. Any error aborts startup.
func New(bindings []Binding, p Provider) (*Broker, error) {
	if p == nil {
		return nil, fmt.Errorf("broker: nil provider")
	}
	if err := ValidateBindings(bindings); err != nil {
		return nil, err
	}
	b := &Broker{provider: p, byAgent: map[string]map[string]*Binding{}}
	for i := range bindings {
		bd := bindings[i]
		bd.pathRe, _ = regexp.Compile("^(?:" + bd.Path + ")$")
		b.bindings = append(b.bindings, bd)
		if b.byAgent[bd.Agent] == nil {
			b.byAgent[bd.Agent] = map[string]*Binding{}
		}
		b.byAgent[bd.Agent][bd.Placeholder] = &b.bindings[len(b.bindings)-1]
	}
	return b, nil
}

// Outcome describes what happened to the placeholders seen on a request.
type Outcome struct {
	Found       bool
	Substituted bool
	Denied      bool
	BindingID   string
	Reason      string
}

// Apply scans headers, query string and body for the agent's placeholders.
//
// If a placeholder is found but its binding does not match the actual
// destination (agent, host, path, method), the request is denied and nothing is
// substituted: this is the defence against exfiltration through an allowlisted
// but unintended destination (D4). Header values are mutated in place; the
// query and body are returned rewritten.
func (b *Broker) Apply(ctx context.Context, agent, method, host, path, rawQuery string,
	h http.Header, body []byte) (Outcome, string, []byte, error) {

	phs := b.byAgent[agent]
	if len(phs) == 0 {
		return Outcome{}, rawQuery, body, nil
	}

	var found []string
	seen := map[string]bool{}
	add := func(ph string) {
		if !seen[ph] {
			seen[ph] = true
			found = append(found, ph)
		}
	}
	for _, vv := range h {
		for _, v := range vv {
			for ph := range phs {
				if containsPlaceholder(v, ph) {
					add(ph)
				}
			}
		}
	}
	for ph := range phs {
		if containsPlaceholder(rawQuery, ph) {
			add(ph)
		}
		if len(body) > 0 && containsPlaceholder(string(body), ph) {
			add(ph)
		}
	}
	if len(found) == 0 {
		return Outcome{}, rawQuery, body, nil
	}

	// Every placeholder must resolve to a binding matching this destination.
	for _, ph := range found {
		bd := phs[ph]
		if !bd.matches(host, path, method) {
			return Outcome{
				Found:     true,
				Denied:    true,
				BindingID: bd.ID,
				Reason: fmt.Sprintf("placeholder for binding %q does not match %s %s%s",
					bd.ID, method, host, path),
			}, rawQuery, body, nil
		}
	}

	// Resolve secrets first: a provider failure must not partially substitute.
	secrets := make(map[string]string, len(found))
	ids := make([]string, 0, len(found))
	for _, ph := range found {
		bd := phs[ph]
		sec, err := b.provider.Get(ctx, bd.SecretID)
		if err != nil {
			return Outcome{Found: true, BindingID: bd.ID}, rawQuery, body,
				fmt.Errorf("broker: binding %q: %w", bd.ID, err)
		}
		secrets[ph] = sec
		ids = append(ids, bd.ID)
	}

	for ph, sec := range secrets {
		for k, vv := range h {
			for i, v := range vv {
				if containsPlaceholder(v, ph) {
					h[k][i] = replacePlaceholder(v, ph, sec)
				}
			}
		}
		rawQuery = replacePlaceholder(rawQuery, ph, sec)
		if len(body) > 0 {
			body = []byte(replacePlaceholder(string(body), ph, sec))
		}
	}

	return Outcome{
		Found:       true,
		Substituted: true,
		BindingID:   strings.Join(ids, ","),
	}, rawQuery, body, nil
}

func (bd *Binding) matches(host, path, method string) bool {
	if !strings.EqualFold(bd.Host, host) {
		return false
	}
	if len(bd.Methods) > 0 {
		ok := false
		for _, m := range bd.Methods {
			if strings.EqualFold(m, method) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return bd.pathRe.MatchString(path)
}

// asciiLower lowercases ASCII only, so byte offsets stay valid for the
// case-insensitive search below (no multi-byte expansion).
func asciiLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// containsPlaceholder reports whether s carries the placeholder in plain form,
// in percent-encoded form (any hex case), or in a form that decodes to it.
// This closes the "percent-encoding evasion" gap: an encoded placeholder is
// still detected and still substituted.
func containsPlaceholder(s, ph string) bool {
	if s == "" || ph == "" {
		return false
	}
	if strings.Contains(s, ph) {
		return true
	}
	enc := url.QueryEscape(ph)
	if strings.Contains(asciiLower(s), asciiLower(enc)) {
		return true
	}
	if dec, err := url.QueryUnescape(s); err == nil && dec != s &&
		strings.Contains(asciiLower(dec), asciiLower(ph)) {
		return true
	}
	return false
}

// replacePlaceholder substitutes every representation of ph in s.
func replacePlaceholder(s, ph, sec string) string {
	if s == "" || ph == "" || !containsPlaceholder(s, ph) {
		return s
	}
	escSec := url.QueryEscape(sec)
	out := strings.ReplaceAll(s, ph, escSec)
	enc := url.QueryEscape(ph)
	out = replaceFold(out, enc, escSec)
	// Non-canonical percent-encodings (e.g. lowercase hex, or encoding chars
	// that need not be encoded) are matched per-character and replaced without
	// decoding the rest of the value.
	re := percentAwareRegexp(ph)
	out = re.ReplaceAllString(out, escSec)
	return out
}

// percentAwareRegexp builds a regex that matches ph even when its bytes are
// percent-encoded (in any hex case), without matching unrelated sequences.
func percentAwareRegexp(ph string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(?i)")
	for i := 0; i < len(ph); i++ {
		c := ph[i]
		fmt.Fprintf(&b, "(?:%c|%%%02x|%%%02X)", c, c, c)
	}
	r, err := regexp.Compile(b.String())
	if err != nil {
		return regexp.MustCompile(regexp.QuoteMeta(ph))
	}
	return r
}

// replaceFold is a case-insensitive literal replace that preserves byte offsets.
func replaceFold(s, old, new string) string {
	if old == "" {
		return s
	}
	ls, lo := asciiLower(s), asciiLower(old)
	var b strings.Builder
	i := 0
	for {
		j := strings.Index(ls[i:], lo)
		if j < 0 {
			b.WriteString(s[i:])
			break
		}
		b.WriteString(s[i : i+j])
		b.WriteString(new)
		i += j + len(old)
	}
	return b.String()
}

// HasBindingForHost reports whether the agent has any binding for host. Used to
// decide whether an upstream response must be scanned for an echoed secret.
func (b *Broker) HasBindingForHost(agent, host string) bool {
	b.mu.RLock()
	defer b.mu.RUnlock()
	for i := range b.bindings {
		bd := &b.bindings[i]
		if bd.Agent == agent && strings.EqualFold(bd.Host, host) {
			return true
		}
	}
	return false
}

// ResponseTokens returns the placeholders and resolved secrets for the agent's
// bindings on host, so the proxy can scan an upstream response for an echoed
// secret or placeholder. A provider failure is returned (fail-closed).
func (b *Broker) ResponseTokens(ctx context.Context, agent, host string) ([]string, error) {
	b.mu.RLock()
	var out []string
	var ids []string
	for i := range b.bindings {
		bd := &b.bindings[i]
		if bd.Agent == agent && strings.EqualFold(bd.Host, host) {
			out = append(out, bd.Placeholder)
			ids = append(ids, bd.SecretID)
		}
	}
	b.mu.RUnlock()
	for _, id := range ids {
		sec, err := b.provider.Get(ctx, id)
		if err != nil {
			return nil, fmt.Errorf("broker: secret %q: %w", id, err)
		}
		out = append(out, sec)
	}
	return out, nil
}

// Bindings returns a copy of the active bindings (no secrets).
func (b *Broker) Bindings() []Binding {
	b.mu.RLock()
	defer b.mu.RUnlock()
	out := make([]Binding, len(b.bindings))
	copy(out, b.bindings)
	for i := range out {
		out[i].pathRe = nil
	}
	return out
}