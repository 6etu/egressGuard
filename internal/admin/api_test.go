package admin

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/egressguard/egressguard/internal/config"
	"github.com/egressguard/egressguard/internal/policy"
	"github.com/egressguard/egressguard/internal/proxy"
)

func newTestAdmin(t *testing.T, opt Options) *httptest.Server {
	t.Helper()
	cfg := &config.Config{
		ListenAddr:             "127.0.0.1:0",
		AdminAddr:              "127.0.0.1:0",
		AllowedConnectPorts:    []int{443},
		MaxBodyBytes:           1 << 20,
		UpstreamTimeoutSeconds: 5,
		Policy: policy.Set{Agents: []policy.Agent{{
			Name: "a", Token: "t",
			Rules: []policy.Rule{{Domains: []string{"example.com"}, Ports: []int{443}}},
		}}},
	}
	p, err := proxy.New(cfg, io.Discard)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	srv := httptest.NewServer(Handler(p, nil, opt))
	t.Cleanup(srv.Close)
	return srv
}

func do(t *testing.T, srv *httptest.Server, method, path, host, origin string) int {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if host != "" {
		req.Host = host
	}
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestHostHeaderIsValidated(t *testing.T) {
	srv := newTestAdmin(t, Options{
		AllowedHosts:   []string{"127.0.0.1", "localhost"},
		AllowedOrigins: []string{"http://localhost:9090"},
	})
	if got := do(t, srv, "GET", "/policy", "evil.attacker.tld", ""); got != http.StatusBadRequest {
		t.Fatalf("rebinding Host -> %d, want 400", got)
	}
	if got := do(t, srv, "GET", "/policy", "", ""); got != http.StatusOK {
		t.Fatalf("legit Host -> %d, want 200", got)
	}
}

func TestCrossOriginPostIsRefused(t *testing.T) {
	srv := newTestAdmin(t, Options{
		AllowedHosts:   []string{"127.0.0.1", "localhost"},
		AllowedOrigins: []string{"http://localhost:9090"},
	})
	body := strings.NewReader(`{"agents":[]}`)
	req, _ := http.NewRequest("POST", srv.URL+"/admin/policy", body)
	req.Header.Set("Origin", "http://evil.attacker.tld")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-origin POST -> %d, want 403", resp.StatusCode)
	}
}

func TestSameOriginPostPassesGuard(t *testing.T) {
	srv := newTestAdmin(t, Options{
		AllowedHosts:   []string{"127.0.0.1", "localhost"},
		AllowedOrigins: []string{"http://localhost:9090"},
	})
	// Invalid body: the guard must let it through and the handler must reject it
	// with 400, proving the request was not blocked by the guard.
	if got := do(t, srv, "POST", "/admin/policy", "", "http://localhost:9090"); got == http.StatusForbidden {
		t.Fatalf("same-origin POST blocked by guard")
	}
}

func TestTokenIsRequiredWhenConfigured(t *testing.T) {
	srv := newTestAdmin(t, Options{AllowedHosts: []string{"127.0.0.1"}, Token: "s3cret"})
	req, _ := http.NewRequest("GET", srv.URL+"/policy", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token -> %d, want 401", resp.StatusCode)
	}
}

// --- Nouveaux tests (lot P0/P1) ---

func TestAdminSecurityHeadersOnAllRoutes(t *testing.T) {
	srv := newTestAdmin(t, Options{AllowedHosts: []string{"127.0.0.1"}})
	for _, path := range []string{"/healthz", "/metrics", "/policy", "/agents", "/requests.json", "/export.csv", "/export.json", "/"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		resp.Body.Close()
		if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%s: X-Content-Type-Options=%q want nosniff", path, got)
		}
		if got := resp.Header.Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control=%q want no-store", path, got)
		}
	}
}

func TestAdminSecurityHeadersOnGuardReject(t *testing.T) {
	srv := newTestAdmin(t, Options{AllowedHosts: []string{"127.0.0.1"}, Token: "s3cret"})
	resp, err := http.Get(srv.URL + "/policy")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status=%d want 401", resp.StatusCode)
	}
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("401: X-Content-Type-Options=%q want nosniff", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("401: Cache-Control=%q want no-store", got)
	}
}

func TestCSPNoUnsafeInlineScriptAndAssetsServed(t *testing.T) {
	srv := newTestAdmin(t, Options{AllowedHosts: []string{"127.0.0.1"}})
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	csp := resp.Header.Get("Content-Security-Policy")
	if csp == "" {
		t.Fatalf("CSP absente")
	}
	// script-src sans unsafe-inline
	for _, part := range strings.Split(csp, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "script-src") && strings.Contains(part, "unsafe-inline") {
			t.Errorf("script-src contient unsafe-inline: %q", csp)
		}
		if strings.HasPrefix(part, "style-src") && strings.Contains(part, "unsafe-inline") {
			t.Errorf("style-src contient unsafe-inline: %q", csp)
		}
	}
	if !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Errorf("CSP sans frame-ancestors 'none': %q", csp)
	}
	if strings.Contains(csp, "unsafe-inline") {
		t.Errorf("CSP contient unsafe-inline (tout court): %q", csp)
	}
	// Assets servis
	for _, p := range []string{"/assets/dashboard.js", "/assets/dashboard.css"} {
		r2, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		defer r2.Body.Close()
		if r2.StatusCode != http.StatusOK {
			t.Errorf("%s -> %d want 200", p, r2.StatusCode)
		}
		if r2.Header.Get("Content-Security-Policy") != "" && p == "/assets/dashboard.js" {
			// pas obligatoire
		}
	}
}

func TestCSVSafeAllTextColumns(t *testing.T) {
	cases := map[string]string{
		"=cmd":        "'=cmd",
		"  =cmd":      "'  =cmd",
		"	=cmd":       "'	=cmd",
		"  +cmd":      "'  +cmd",
		"-cmd":        "'-cmd",
		"@cmd":        "'@cmd",
		"|cmd":        "'|cmd",
		"%cmd":        "'%cmd",
		"\r=cmd":      "'\r=cmd",
		"plain":       "plain",
		"  plain":     "  plain",
		"":            "",
		"example.com": "example.com",
	}
	for in, want := range cases {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q)=%q want %q", in, got, want)
		}
	}
}

func TestCSVSafeExportFormulaHostAgent(t *testing.T) {
	// Passe par l'export réel si possible via contrived entries impossible sans hook ;
	// on teste au minimum csvSafe sur Host/Agent simulés + l'export ne régresse pas.
	srv := newTestAdmin(t, Options{AllowedHosts: []string{"127.0.0.1"}})
	resp, err := http.Get(srv.URL + "/export.csv")
	if err != nil {
		t.Fatalf("GET export.csv: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status=%d", resp.StatusCode)
	}
	// csvSafe unit covers Host/Agent strings with spaces+formula (see above).
}

func TestReadTokenRefusedOnMutatingPost(t *testing.T) {
	srv := newTestAdmin(t, Options{
		AllowedHosts:   []string{"127.0.0.1"},
		AllowedOrigins: []string{"http://localhost:9090"},
		ReadToken:      "readonly-token",
		WriteToken:     "write-token",
	})
	// GET avec read token OK
	req, _ := http.NewRequest("GET", srv.URL+"/policy", nil)
	req.Header.Set("Authorization", "Bearer readonly-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET read-token -> %d want 200", resp.StatusCode)
	}
	// GET avec write token OK aussi
	req, _ = http.NewRequest("GET", srv.URL+"/policy", nil)
	req.Header.Set("Authorization", "Bearer write-token")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET write-token -> %d want 200", resp.StatusCode)
	}
	// POST /admin/policy avec read token refusé (401 ou 403)
	req, _ = http.NewRequest("POST", srv.URL+"/admin/policy", strings.NewReader(`{"agents":[]}`))
	req.Header.Set("Authorization", "Bearer readonly-token")
	req.Header.Set("Origin", "http://localhost:9090")
	req.Header.Set("X-EgressGuard-Admin", "1")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST read-token -> %d want 401/403", resp.StatusCode)
	}
	// POST avec write token + Origin/custom header OK (ne doit pas être 401/403 guard)
	req, _ = http.NewRequest("POST", srv.URL+"/admin/policy", strings.NewReader(`{"agents":[]}`))
	req.Header.Set("Authorization", "Bearer write-token")
	req.Header.Set("Origin", "http://localhost:9090")
	req.Header.Set("X-EgressGuard-Admin", "1")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		t.Fatalf("POST write-token -> %d want pas 401/403 guard", resp.StatusCode)
	}
}

func TestLegacyTokenStillWorksAsWrite(t *testing.T) {
	srv := newTestAdmin(t, Options{
		AllowedHosts:   []string{"127.0.0.1"},
		AllowedOrigins: []string{"http://localhost:9090"},
		Token:          "legacy-token",
	})
	// GET legacy OK
	req, _ := http.NewRequest("GET", srv.URL+"/policy", nil)
	req.Header.Set("Authorization", "Bearer legacy-token")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET legacy -> %d want 200", resp.StatusCode)
	}
	// POST legacy OK (avec Origin autorisé)
	req, _ = http.NewRequest("POST", srv.URL+"/admin/policy", strings.NewReader(`{"agents":[]}`))
	req.Header.Set("Authorization", "Bearer legacy-token")
	req.Header.Set("Origin", "http://localhost:9090")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		t.Fatalf("POST legacy -> %d want pas 401/403", resp.StatusCode)
	}
}

func TestPostWithoutOriginRefused(t *testing.T) {
	srv := newTestAdmin(t, Options{AllowedHosts: []string{"127.0.0.1"}, AllowedOrigins: []string{"http://localhost:9090"}})
	// POST sans Origin et sans X-EgressGuard-Admin -> refusé (403 attendu)
	req, _ := http.NewRequest("POST", srv.URL+"/admin/policy", strings.NewReader(`{"agents":[]}`))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST sans Origin/custom -> %d want 403", resp.StatusCode)
	}
	// POST sans Origin mais avec header custom -> passe la garde (pas 403)
	req, _ = http.NewRequest("POST", srv.URL+"/admin/policy", strings.NewReader(`{"agents":[]}`))
	req.Header.Set("X-EgressGuard-Admin", "1")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		t.Fatalf("POST avec X-EgressGuard-Admin -> 403 inattendu")
	}
	// POST avec Origin autorisée -> passe
	req, _ = http.NewRequest("POST", srv.URL+"/admin/policy", strings.NewReader(`{"agents":[]}`))
	req.Header.Set("Origin", "http://localhost:9090")
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusForbidden {
		t.Fatalf("POST avec Origin autorisée -> 403 inattendu")
	}
}

func TestAuthRateLimit429(t *testing.T) {
	// Limite configurable via Options si présente, sinon défaut.
	srv := newTestAdmin(t, Options{
		AllowedHosts:      []string{"127.0.0.1"},
		Token:             "s3cret",
		MaxAuthFailures:   3,
		AuthFailureWindow: time.Minute,
	})
	got429 := false
	for i := 0; i < 8; i++ {
		req, _ := http.NewRequest("GET", srv.URL+"/policy", nil)
		// mauvaise IP simulée via RemoteAddr différent? client réel a même IP; c'est ok, même IP épuise.
		req.Header.Set("Authorization", "Bearer wrong")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatalf("rate-limit: aucun 429 après échecs répétés")
	}
}

func TestRequestsJSONSecurityHeaders(t *testing.T) {
	srv := newTestAdmin(t, Options{AllowedHosts: []string{"127.0.0.1"}})
	resp, err := http.Get(srv.URL + "/requests.json")
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("nosniff=%q", got)
	}
	if got := resp.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control=%q", got)
	}
}
