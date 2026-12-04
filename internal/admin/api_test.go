package admin

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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