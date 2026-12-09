// Package admin exposes the control plane: metrics, policy inspection and
// reload. It is meant to be bound to loopback or a dedicated admin network.
//
// Loopback is not a trust boundary against a browser: DNS rebinding (the
// Ollama CVE-2024-28224 class) lets a remote page reach a loopback API and read
// its responses. The handler therefore validates the Host header and rejects
// cross-site browser requests, in addition to the optional bearer token.
package admin

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strings"

	"github.com/egressguard/egressguard/internal/policy"
	"github.com/egressguard/egressguard/internal/proxy"
)

// Options configures the admin handler.
type Options struct {
	// AllowedHosts are accepted Host header values (host or host:port).
	AllowedHosts []string
	// AllowedOrigins are accepted Origin header values for browser requests.
	AllowedOrigins []string
	// Token, when non-empty, requires Authorization: Bearer <token>.
	Token string
}

// Handler builds the admin mux. reload is invoked by POST /admin/reload and
// must be safe to call concurrently.
func Handler(p *proxy.Proxy, reload func() error, opt Options) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte("ok\n"))
	})

	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = w.Write([]byte(p.Metrics().Render()))
	})

	// Policy inspection: tokens are never rendered.
	mux.HandleFunc("/policy", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, p.PolicySnapshot())
	})

	mux.HandleFunc("/agents", func(w http.ResponseWriter, r *http.Request) {
		type agentInfo struct {
			Name  string `json:"name"`
			Rules int    `json:"rules"`
		}
		var out []agentInfo
		for _, a := range p.Agents() {
			out = append(out, agentInfo{Name: a.Name, Rules: len(a.Rules)})
		}
		writeJSON(w, out)
	})

	// POST /admin/reload re-reads the document from disk. A rejected document
	// returns 500 and the running policy is unchanged.
	mux.HandleFunc("/admin/reload", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if reload == nil {
			http.Error(w, "reload not configured", http.StatusServiceUnavailable)
			return
		}
		if err := reload(); err != nil {
			http.Error(w, "reload rejected: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]string{"status": "reloaded"})
	})

	// POST /admin/policy applies a policy document supplied by the caller
	// without touching the file on disk. Useful for GitOps-style push.
	mux.HandleFunc("/admin/policy", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var set policy.Set
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
		if err := dec.Decode(&set); err != nil {
			http.Error(w, "parse: "+err.Error(), http.StatusBadRequest)
			return
		}
		if err := set.Validate(); err != nil {
			p.Metrics().PolicyStale.Add(1)
			http.Error(w, "invalid policy: "+err.Error(), http.StatusBadRequest)
			return
		}
		p.SetPolicy(&set)
		p.Metrics().PolicyReqs.Add(1)
		writeJSON(w, map[string]string{"status": "applied"})
	})

	// Dashboard and exports share the same guard (Host/Origin/token).
	mux.Handle("/", dashboardHandler(p))

	return guard(opt, mux)
}

// guard applies, in order: Host validation (anti-rebinding), bearer auth, and
// Origin validation (anti-CSRF for browser clients).
func guard(opt Options, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !hostAllowed(r.Host, opt.AllowedHosts) {
			http.Error(w, "invalid Host header", http.StatusBadRequest)
			return
		}
		auth := r.Header.Get("Authorization")
		tokenOK := false
		if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
			tokenOK = subtle.ConstantTimeCompare([]byte(strings.TrimSpace(auth[7:])), []byte(opt.Token)) == 1
		}
		if opt.Token != "" && !tokenOK {
			w.Header().Set("WWW-Authenticate", `Bearer realm="egressguard"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !originAllowed(r, opt.AllowedOrigins) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hostAllowed accepts only the configured host or host:port values. A request
// whose Host is an attacker-controlled domain (the rebinding case) is refused.
func hostAllowed(host string, allowed []string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	hostname = strings.Trim(hostname, "[]")
	for _, a := range allowed {
		a = strings.ToLower(strings.TrimSpace(a))
		if a == "" {
			continue
		}
		if a == host || a == hostname {
			return true
		}
		ah := a
		if h, _, err := net.SplitHostPort(a); err == nil {
			ah = h
		}
		if strings.Trim(ah, "[]") == hostname {
			return true
		}
	}
	return false
}

// originAllowed rejects browser requests that carry a foreign Origin or a
// cross-site Sec-Fetch-Site. Non-browser clients (no Origin) are unaffected.
func originAllowed(r *http.Request, allowed []string) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
		return false
	}
	for _, a := range allowed {
		if strings.EqualFold(strings.TrimSpace(a), origin) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}