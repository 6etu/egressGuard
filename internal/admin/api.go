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
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/egressguard/egressguard/internal/policy"
	"github.com/egressguard/egressguard/internal/proxy"
)

// Options configures the admin handler.
type Options struct {
	// AllowedHosts are accepted Host header values (host or host:port).
	AllowedHosts []string
	// AllowedOrigins are accepted Origin header values for browser requests.
	AllowedOrigins []string
	// Token, when non-empty, requires Authorization: Bearer ***.
	// Legacy token: treated as a write token (full access) for backward
	// compatibility. If ReadToken/WriteToken are set they take precedence
	// (Token still accepted as legacy write token).
	Token string
	// ReadToken, when non-empty, allows read-only access (GET routes,
	// dashboard data). Mutating POST /admin/* routes require WriteToken
	// (or legacy Token).
	ReadToken string
	// WriteToken, when non-empty, allows full access including mutating
	// POST /admin/* routes.
	WriteToken string
	// MaxAuthFailures is the number of failed auth attempts per IP within
	// AuthFailureWindow before 429. Zero means default (10).
	MaxAuthFailures int
	// AuthFailureWindow is the sliding window for auth failures. Zero means default (1 minute).
	AuthFailureWindow time.Duration
	// Logger, when non-nil, receives guard refusals. Nil means slog.Default().
	Logger *slog.Logger
}

const (
	defaultMaxAuthFailures   = 10
	defaultAuthFailureWindow = time.Minute
	adminCustomHeader        = "X-EgressGuard-Admin"
)

type authLimiter struct {
	mu       sync.Mutex
	failures map[string][]time.Time
	max      int
	window   time.Duration
}

func newAuthLimiter(max int, window time.Duration) *authLimiter {
	if max <= 0 {
		max = defaultMaxAuthFailures
	}
	if window <= 0 {
		window = defaultAuthFailureWindow
	}
	return &authLimiter{failures: make(map[string][]time.Time), max: max, window: window}
}

func (l *authLimiter) exceeded(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(ip)
	return len(l.failures[ip]) >= l.max
}

func (l *authLimiter) recordFailure(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pruneLocked(ip)
	l.failures[ip] = append(l.failures[ip], time.Now())
	if len(l.failures) > 10000 {
		for k := range l.failures {
			l.pruneLocked(k)
			if len(l.failures[k]) == 0 {
				delete(l.failures, k)
			}
		}
	}
}

func (l *authLimiter) pruneLocked(ip string) {
	ts := l.failures[ip]
	cutoff := time.Now().Add(-l.window)
	i := 0
	for i < len(ts) && ts[i].Before(cutoff) {
		i++
	}
	if i == 0 {
		return
	}
	if i == len(ts) {
		delete(l.failures, ip)
		return
	}
	l.failures[ip] = append([]time.Time(nil), ts[i:]...)
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	if r.RemoteAddr != "" {
		return r.RemoteAddr
	}
	return "unknown"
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

func bearerToken(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") {
		return strings.TrimSpace(auth[7:])
	}
	return ""
}

func tokenMatches(provided, expected string) bool {
	if expected == "" || provided == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}

// tokenLevel: 0 = none/invalid, 1 = read, 2 = write. Legacy Token counts as write.
func tokenLevel(r *http.Request, opt Options) int {
	provided := bearerToken(r)
	if provided == "" {
		return 0
	}
	if tokenMatches(provided, opt.WriteToken) || tokenMatches(provided, opt.Token) {
		return 2
	}
	if tokenMatches(provided, opt.ReadToken) {
		return 1
	}
	return 0
}

func authConfigured(opt Options) bool {
	return opt.Token != "" || opt.ReadToken != "" || opt.WriteToken != ""
}

func isMutatingAdminRoute(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	path := r.URL.Path
	return path == "/admin/policy" || path == "/admin/reload" || strings.HasPrefix(path, "/admin/")
}

// guard applies, in order: security headers, Host validation (anti-rebinding),
// bearer auth with roles + rate-limit, and Origin/custom-header validation
// (anti-CSRF for browser clients and non-browser POSTs).
func guard(opt Options, next http.Handler) http.Handler {
	logger := opt.Logger
	if logger == nil {
		logger = slog.Default()
	}
	limiter := newAuthLimiter(opt.MaxAuthFailures, opt.AuthFailureWindow)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		ip := clientIP(r)
		if !hostAllowed(r.Host, opt.AllowedHosts) {
			logger.Warn("admin guard: invalid Host", "status", http.StatusBadRequest, "ip", ip, "host", r.Host, "path", r.URL.Path, "method", r.Method)
			http.Error(w, "invalid Host header", http.StatusBadRequest)
			return
		}
		if authConfigured(opt) && limiter.exceeded(ip) {
			logger.Warn("admin guard: auth rate-limit exceeded", "status", http.StatusTooManyRequests, "ip", ip, "path", r.URL.Path)
			w.Header().Set("Retry-After", "60")
			http.Error(w, "too many failed authentication attempts", http.StatusTooManyRequests)
			return
		}
		if authConfigured(opt) {
			level := tokenLevel(r, opt)
			if isMutatingAdminRoute(r) {
				if level < 2 {
					if level == 0 {
						limiter.recordFailure(ip)
					}
					logger.Warn("admin guard: unauthorized/forbidden mutating route", "status", http.StatusUnauthorized, "ip", ip, "path", r.URL.Path, "method", r.Method, "level", level)
					w.Header().Set("WWW-Authenticate", `Bearer realm="egressguard"`)
					if level == 1 {
						http.Error(w, "forbidden: write token required", http.StatusForbidden)
					} else {
						http.Error(w, "unauthorized", http.StatusUnauthorized)
					}
					return
				}
			} else if level == 0 {
				limiter.recordFailure(ip)
				logger.Warn("admin guard: unauthorized", "status", http.StatusUnauthorized, "ip", ip, "path", r.URL.Path, "method", r.Method)
				w.Header().Set("WWW-Authenticate", `Bearer realm="egressguard"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		if !originAllowed(r, opt.AllowedOrigins) {
			logger.Warn("admin guard: cross-origin refused", "status", http.StatusForbidden, "ip", ip, "path", r.URL.Path, "method", r.Method, "origin", r.Header.Get("Origin"))
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		if isMutatingAdminRoute(r) {
			origin := r.Header.Get("Origin")
			hasCustom := r.Header.Get(adminCustomHeader) != ""
			if origin == "" && !hasCustom {
				logger.Warn("admin guard: mutating POST without Origin and without custom header", "status", http.StatusForbidden, "ip", ip, "path", r.URL.Path, "method", r.Method)
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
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
// cross-site Sec-Fetch-Site. Non-browser clients (no Origin) are unaffected
// for safe methods; mutating POSTs are handled separately in guard.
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
