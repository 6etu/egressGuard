// Package broker implements credential brokering: the sandbox only ever holds
// a write-only placeholder, and the real secret is substituted by the proxy at
// the moment the request leaves, for one exact binding (agent + host + path +
// method). A placeholder seen anywhere else is denied, never forwarded.
package broker

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"unsafe"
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

	// Precomputed at New() (Phase 2 perf): the percent-aware regexp used for
	// substitution and the ASCII-lowercased forms used by the case-insensitive
	// placeholder scan. Compiling percentAwareRegexp per substitution cost
	// ~45µs / 224 allocs per call (see docs/PERFORMANCE.md); caching it per
	// binding is semantics-preserving because Placeholder is immutable here.
	encRe    *regexp.Regexp
	encPh    string
	lowerPh  string
	lowerEnc string
}

// Provider resolves a secret id to its plaintext. Implementations must fail
// closed (return an error) when the secret is unavailable.
type Provider interface {
	Get(ctx context.Context, id string) (string, error)
}

// FileProvider reads secrets from the encrypted vault. The vault and key are
// guarded so a live reload can swap both atomically while requests are in
// flight: each Get sees one consistent (vault, key) pair, never a mix.
type FileProvider struct {
	mu    sync.RWMutex
	Vault *Vault
	Key   []byte
}

func (f *FileProvider) Get(_ context.Context, id string) (string, error) {
	f.mu.RLock()
	v, k := f.Vault, f.Key
	f.mu.RUnlock()
	if v == nil {
		return "", fmt.Errorf("broker: secret %q: vault not loaded", id)
	}
	return v.Get(k, id)
}

// Reload re-reads the master key and vault from disk and swaps them atomically.
// It is fail-closed: on any read/parse error the previously loaded pair stays
// active. The key is never created here (LoadKey, not LoadOrCreateKey): a
// missing key after a rotation is an error, not a fresh vault.
func (f *FileProvider) Reload(keyPath, vaultPath string) error {
	key, err := LoadKey(keyPath)
	if err != nil {
		return err
	}
	v, err := LoadVault(vaultPath)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.Vault = v
	f.Key = key
	f.mu.Unlock()
	return nil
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
		bd.encRe = percentAwareRegexp(bd.Placeholder)
		bd.encPh = url.QueryEscape(bd.Placeholder)
		bd.lowerPh = asciiLower(bd.Placeholder)
		bd.lowerEnc = asciiLower(bd.encPh)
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
			for ph, bd := range phs {
				if containsPlaceholderPre(v, ph, bd.lowerPh, bd.encPh, bd.lowerEnc) {
					add(ph)
				}
			}
		}
	}
	// Scan the path too: a placeholder in a path segment is still a
	// placeholder and must follow the same binding rule.
	for ph, bd := range phs {
		if containsPlaceholderPre(path, ph, bd.lowerPh, bd.encPh, bd.lowerEnc) {
			add(ph)
		}
	}
	for ph, bd := range phs {
		if containsPlaceholderPre(rawQuery, ph, bd.lowerPh, bd.encPh, bd.lowerEnc) {
			add(ph)
		}
		if len(body) > 0 && containsPlaceholderBytes(body, ph, bd.lowerPh, bd.encPh, bd.lowerEnc) {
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
		// Headers and body receive the secret verbatim (QueryEscape would
		// corrupt '+' '/' '=' in a credential). Only the query string is
		// percent-encoded, where that encoding is the wire format. When the
		// binding declares a Header, substitution in headers is scoped to
		// it: a placeholder elsewhere must not silently become a credential.
		bd := phs[ph]
		for k, vv := range h {
			if bd.Header != "" && !strings.EqualFold(k, bd.Header) {
				continue
			}
			for i, v := range vv {
				if containsPlaceholderPre(v, ph, bd.lowerPh, bd.encPh, bd.lowerEnc) {
					h[k][i] = replacePlaceholderRawCached(v, ph, sec, bd.encRe, bd.lowerEnc)
				}
			}
		}
		rawQuery = replacePlaceholderCached(rawQuery, ph, sec, bd.encRe, bd.lowerEnc)
		if len(body) > 0 {
			body = []byte(replacePlaceholderRawCached(unsafeBytesString(body), ph, sec, bd.encRe, bd.lowerEnc))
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
// unsafeStringBytes / unsafeBytesString are zero-copy string↔[]byte views.
// Callers must never mutate through the view nor retain it beyond the
// backing value's lifetime; every use here is a read-only Contains/scan
// within the same call.
func unsafeStringBytes(s string) []byte {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Slice(unsafe.StringData(s), len(s))
}

func unsafeBytesString(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return unsafe.String(&b[0], len(b))
}

func asciiLower(s string) string {
	// Fast path: already lowercase (the common case for placeholders and
	// most header values) avoids the []byte copy entirely.
	needs := false
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			needs = true
			break
		}
	}
	if !needs {
		return s
	}
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// asciiLowerInto is asciiLower with a caller-provided scratch buffer: the
// lowercased bytes are appended to dst's backing array only when capacity
// allows reuse (the caller owns dst). It returns the lowered string.
func asciiLowerInto(dst []byte, s string) string {
	if cap(dst) < len(s) {
		return asciiLower(s)
	}
	buf := dst[:len(s)]
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		buf[i] = c
	}
	return string(buf) // copies when converting; kept for API symmetry
}

// containsAny reports whether s contains any of needles (plain substring).
func containsAny(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// containsFold reports whether s contains needle case-insensitively
// (ASCII), without allocating a lowercased copy of s: it scans with a
// manual fold compare. Placeholder needles are ASCII (`EGRESS_PHC_…`), so
// ASCII folding is exact for them; non-ASCII bytes in s never fold-match
// an ASCII needle byte incorrectly.
func containsFold(s, needle string) bool {
	if needle == "" {
		return true
	}
	if len(s) < len(needle) {
		return false
	}
	for i := 0; i+len(needle) <= len(s); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			a, b := s[i+j], needle[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if b >= 'A' && b <= 'Z' {
				b += 'a' - 'A'
			}
			if a != b {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// containsBytesFold is containsFold over bytes, avoiding string(body).
func containsBytesFold(b []byte, needle string) bool {
	if needle == "" {
		return true
	}
	if len(b) < len(needle) {
		return false
	}
	for i := 0; i+len(needle) <= len(b); i++ {
		match := true
		for j := 0; j < len(needle); j++ {
			a, c := b[i+j], needle[j]
			if a >= 'A' && a <= 'Z' {
				a += 'a' - 'A'
			}
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			if a != c {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
}

// containsPlaceholder reports whether s carries the placeholder in plain form,
// in percent-encoded form (any hex case), or in a form that decodes to it.
// This closes the "percent-encoding evasion" gap: an encoded placeholder is
// still detected and still substituted.
func containsPlaceholder(s, ph string) bool {
	enc := url.QueryEscape(ph)
	return containsPlaceholderPre(s, ph, asciiLower(ph), enc, asciiLower(enc))
}

// containsPlaceholderPre is containsPlaceholder with the lowercased/encoded
// needle forms precomputed by the caller (see Binding in New), avoiding a
// QueryEscape + two asciiLower allocations per scan.
func containsPlaceholderPre(s, ph, lowerPh, enc, lowerEnc string) bool {
	if s == "" || ph == "" {
		return false
	}
	if strings.Contains(s, ph) {
		return true
	}
	if strings.Contains(asciiLower(s), lowerEnc) {
		return true
	}
	// Repeatedly percent-decode (bounded): double-encoded placeholders
	// ("%2545GRESS...") must not slip past detection.
	cur := s
	for i := 0; i < 3; i++ {
		dec, err := url.QueryUnescape(cur)
		if err != nil || dec == cur {
			break
		}
		cur = dec
		if containsFold(cur, lowerPh) {
			return true
		}
	}
	// JSON unicode escapes / HTML entities that decode to the placeholder.
	if strings.Contains(s, `\u`) {
		dec := decodeUnicodeEscapes(s)
		if containsFold(dec, lowerPh) {
			return true
		}
	}
	if strings.Contains(strings.ToLower(s), "&") {
		dec := decodeHTMLEntities(s)
		if containsFold(dec, lowerPh) {
			return true
		}
	}
	return false
}

// containsPlaceholderBytes is containsPlaceholder over raw bytes, for the
// body scan: it avoids the string(body) copy (up to MaxBodyBytes) per
// placeholder. Detection semantics are identical: plain, encoded
// (fold), and decoded forms are all checked.
func containsPlaceholderBytes(body []byte, ph, lowerPh, enc, lowerEnc string) bool {
	if len(body) == 0 || ph == "" {
		return false
	}
	if bytes.Contains(body, unsafeStringBytes(ph)) {
		return true
	}
	if containsBytesFold(body, lowerEnc) {
		return true
	}
	// Encoded/decode forms need the string view, but only reach here when a
	// '%' is present at all (otherwise neither the encoded needle nor any
	// decoded form can be present, and \u/& forms are checked on the string
	// copy below only when their triggers exist).
	s := unsafeBytesString(body)
	if strings.Contains(s, `\u`) || strings.Contains(s, "%") || strings.Contains(s, "&") {
		return containsPlaceholderPre(s, ph, lowerPh, enc, lowerEnc)
	}
	return false
}

func decodeUnicodeEscapes(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+5 < len(s) && s[i+1] == 'u' {
			if n, err := strconv.ParseInt(s[i+2:i+6], 16, 32); err == nil {
				b.WriteRune(rune(n))
				i += 5
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

var htmlEntityRe = regexp.MustCompile(`&#x([0-9a-fA-F]+);|&#([0-9]+);|&(amp|lt|gt|quot|apos);`)

func decodeHTMLEntities(s string) string {
	return htmlEntityRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := htmlEntityRe.FindStringSubmatch(m)
		if sub[1] != "" {
			if n, err := strconv.ParseInt(sub[1], 16, 32); err == nil {
				return string(rune(n))
			}
		}
		if sub[2] != "" {
			if n, err := strconv.ParseInt(sub[2], 10, 32); err == nil {
				return string(rune(n))
			}
		}
		switch sub[3] {
		case "amp":
			return "&"
		case "lt":
			return "<"
		case "gt":
			return ">"
		case "quot":
			return "\""
		case "apos":
			return "'"
		}
		return m
	})
}

// replacePlaceholder substitutes every representation of ph in s with the
// percent-encoded secret. It is used for the query string, where encoding is
// the wire format.
func replacePlaceholder(s, ph, sec string) string {
	return replacePlaceholderImpl(s, ph, url.QueryEscape(sec), nil, asciiLower(url.QueryEscape(ph)))
}

// replacePlaceholderRaw substitutes with the secret verbatim, for headers
// and bodies where QueryEscape would corrupt the credential.
func replacePlaceholderRaw(s, ph, sec string) string {
	return replacePlaceholderImpl(s, ph, sec, nil, "")
}

// replacePlaceholderRawCached is replacePlaceholderRaw with the binding's
// precompiled percent-aware regexp (see New); used on the Apply hot path.
func replacePlaceholderRawCached(s, ph, sec string, re *regexp.Regexp, lowerEnc string) string {
	return replacePlaceholderImpl(s, ph, sec, re, lowerEnc)
}

// replacePlaceholderCached is replacePlaceholder with the binding's cached
// regexp/lowerEnc; the QueryEscape of the secret is on the query hot path.
func replacePlaceholderCached(s, ph, sec string, re *regexp.Regexp, lowerEnc string) string {
	return replacePlaceholderImpl(s, ph, url.QueryEscape(sec), re, lowerEnc)
}

func replacePlaceholderImpl(s, ph, replacement string, re *regexp.Regexp, lowerEnc string) string {
	if s == "" || ph == "" || !containsPlaceholder(s, ph) {
		return s
	}
	out := strings.ReplaceAll(s, ph, replacement)
	if lowerEnc == "" {
		lowerEnc = asciiLower(url.QueryEscape(ph))
	}
	out = replaceFoldPre(out, lowerEnc, replacement)
	// Non-canonical percent-encodings (e.g. lowercase hex, or encoding chars
	// that need not be encoded) are matched per-character and replaced without
	// decoding the rest of the value.
	if re == nil {
		re = percentAwareRegexp(ph)
	}
	out = re.ReplaceAllString(out, replacement)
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
// lowerOld, when non-empty, is asciiLower(old) precomputed by the caller.
func replaceFold(s, old, new string, lowerOld string) string {
	if lowerOld != "" {
		return replaceFoldPre(s, lowerOld, new)
	}
	return replaceFoldPre(s, asciiLower(old), new)
}

// replaceFoldPre replaces every ASCII-case-insensitive occurrence of the
// already-lowercased needle lowerOld in s with new, preserving offsets.
func replaceFoldPre(s, lowerOld, new string) string {
	if lowerOld == "" {
		return s
	}
	ls := asciiLower(s)
	lo := lowerOld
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
		i += j + len(lo)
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
		out[i].encRe = nil
	}
	return out
}
