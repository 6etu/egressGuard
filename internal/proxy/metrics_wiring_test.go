package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/egressguard/egressguard/internal/config"
	"github.com/egressguard/egressguard/internal/policy"
)

func mustPort(t *testing.T, hostport string) int {
	t.Helper()
	_, ps, err := net.SplitHostPort(hostport)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", hostport, err)
	}
	n, err := strconv.Atoi(ps)
	if err != nil {
		t.Fatalf("port %q: %v", ps, err)
	}
	return n
}

const wiringTestToken = "egtok_wiring_0123456789"

// wiringUpstream is a TLS origin echoing "ok <method> <body>".
func wiringUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "ok %s %s", r.Method, string(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// wiringProxy builds a proxy exactly like the integration harness, with an
// optional audit persist file ("" = disabled). It also returns the proxy so
// tests can inspect metrics and (white-box) break the audit handle.
func wiringProxy(t *testing.T, upPort int, persistFile string, persistMax int64) (*Proxy, *httptest.Server, *x509.CertPool) {
	t.Helper()
	cfg := &config.Config{
		ListenAddr:             "127.0.0.1:0",
		AdminAddr:              "127.0.0.1:0",
		AllowedConnectPorts:    []int{443, upPort},
		MaxBodyBytes:           1 << 20,
		UpstreamTimeoutSeconds: 5,
		AllowPrivateNetworks:   true,
		// Test-only, same as test/integration: the httptest origin uses a
		// self-signed certificate. Never set in production config.
		UpstreamInsecureSkipVerify: true,
		Policy: policy.Set{Agents: []policy.Agent{{
			Name:  "test-agent",
			Token: wiringTestToken,
			Rules: []policy.Rule{{Domains: []string{"127.0.0.1"}, Ports: []int{443, upPort}, Methods: []string{"GET"}}},
		}}},
	}
	if persistFile != "" {
		cfg.Audit.PersistFile = persistFile
		cfg.Audit.PersistMaxBytes = persistMax
	}
	p, err := New(cfg, io.Discard)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(p.log.Close)
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return p, srv, p.CAPool()
}

// wiringConnect performs CONNECT to target with the given token, then (when
// the handshake succeeds) one GET /hello through the tunnel. It returns the
// inner response status (0 when the tunnel never got that far).
func wiringConnect(t *testing.T, srv *httptest.Server, pool *x509.CertPool, target, token string) (connectStatus, innerStatus int, innerBody string) {
	t.Helper()
	proxyAddr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-EgressGuard-Agent: %s\r\n\r\n", target, target, token)
	br := bufio.NewReader(conn)
	connectResp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if connectResp.StatusCode != http.StatusOK {
		return connectResp.StatusCode, 0, ""
	}
	host, _, _ := net.SplitHostPort(target)
	tconn := tls.Client(&bufferedReaderConn{Conn: conn, r: br}, &tls.Config{RootCAs: pool, ServerName: host, NextProtos: []string{"http/1.1"}})
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("tls handshake: %v", err)
	}
	fmt.Fprintf(tconn, "GET /hello HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
	resp, err := http.ReadResponse(bufio.NewReader(tconn), nil)
	if err != nil {
		t.Fatalf("read tunneled response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	return http.StatusOK, resp.StatusCode, string(body)
}

type bufferedReaderConn struct {
	net.Conn
	r io.Reader
}

func (c *bufferedReaderConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// --- (1) labeled metrics wired at every verdict point -----------------------

func TestProxyLabeledMetricsRecordVerdicts(t *testing.T) {
	up := wiringUpstream(t)
	u, _ := url.Parse(up.URL)
	p, srv, pool := wiringProxy(t, mustPort(t, u.Host), "", 0)

	// One allowed request through the tunnel.
	cs, is, body := wiringConnect(t, srv, pool, u.Host, wiringTestToken)
	if cs != http.StatusOK || is != http.StatusOK || !strings.Contains(body, "ok GET") {
		t.Fatalf("allowed flow: connect=%d inner=%d body=%q", cs, is, body)
	}
	// One unknown-token CONNECT.
	cs, _, _ = wiringConnect(t, srv, pool, u.Host, "egtok_bogus_token_000000")
	if cs != http.StatusForbidden {
		t.Fatalf("unknown token: CONNECT status = %d, want 403", cs)
	}
	// One clear-text request.
	resp, err := http.Get(srv.URL + "/x")
	if err != nil {
		t.Fatalf("cleartext GET: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("cleartext: status = %d, want 400", resp.StatusCode)
	}

	rendered := p.Metrics().Render()
	for _, want := range []string{
		`egressguard_requests_by_label_total{agent="test-agent",verdict="allow"} 1`,
		`egressguard_requests_by_label_total{agent="",verdict="deny_unknown_agent"} 1`,
		// Clear-text carries the raw header value (here absent) — Inc is
		// called with that same value, so the label is "".
		`egressguard_requests_by_label_total{agent="",verdict="deny_cleartext"} 1`,
	} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("metrics missing %q\n---\n%s", want, rendered)
		}
	}
	// Legacy atomics kept in sync (compat).
	if p.Metrics().Allowed.Load() != 1 || p.Metrics().Denied.Load() != 2 {
		t.Fatalf("legacy atomics: allowed=%d denied=%d, want 1/2",
			p.Metrics().Allowed.Load(), p.Metrics().Denied.Load())
	}
}

// --- (2) strict-audit wiring -------------------------------------------------

// TestStrictAuditFailClosesAllowedRequest: with persistence configured, the
// proxy enables strict mode; once persisted writes start failing, an
// otherwise-allowed request is refused fail-closed (403 on the tunnel)
// instead of being forwarded.
func TestStrictAuditFailClosesAllowedRequest(t *testing.T) {
	up := wiringUpstream(t)
	u, _ := url.Parse(up.URL)
	// Tiny rotation threshold (audit defaults 16 MiB / 5 files): the journal
	// file starts at 1 byte so the VERY NEXT persisted line must rotate, and
	// non-empty directories named persistPath+".1" .. ".5" (the whole backup
	// chain) make every rotate-rename fail — rename of a non-empty dir onto
	// an existing dir fails on both Windows and Unix, and rotation walks
	// high-to-low so a partial chain (.1/.2 only) would free itself. This
	// drives the strict failure counter up. Public API only — Logger
	// internals live in package audit and are not reachable from here.
	dir := t.TempDir()
	persistPath := filepath.Join(dir, "audit.jsonl")
	if err := os.WriteFile(persistPath, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{".1", ".2", ".3", ".4", ".5"} {
		blocker := persistPath + suffix
		if err := os.Mkdir(blocker, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(blocker, "marker"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, srv, pool := wiringProxy(t, mustPort(t, u.Host), persistPath, 100)

	// Strict mode must be ON as soon as persistence is configured: the first
	// failed write must be counted (this is what flips the guard).
	if got := p.log.PersistenceFailures(); got != 0 {
		t.Fatalf("baseline failures = %d, want 0 at boot", got)
	}

	// Baseline: healthy flow. A plain "allow" is NOT persisted by default
	// (PersistAllow=false), so it neither rotates nor can it trip the guard
	// yet — the guard needs a persisted verdict to observe the breakage,
	// exactly like production (deny_*/fail_closed always persist).
	_, is, body := wiringConnect(t, srv, pool, u.Host, wiringTestToken)
	if is != http.StatusOK || !strings.Contains(body, "ok GET") {
		t.Fatalf("healthy flow: inner=%d body=%q", is, body)
	}

	// One always-persisted verdict (unknown token -> deny_unknown_agent)
	// now hits the broken rotation and increments the strict counter.
	_, _, _ = wiringConnect(t, srv, pool, u.Host, "egtok_bogus_token_000000")
	if got := p.log.PersistenceFailures(); got < 1 {
		t.Fatalf("PersistenceFailures = %d after broken rotation, want >= 1 (strict not enabled?)", got)
	}

	// The next otherwise-allowed request must fail closed BEFORE forwarding:
	// 403 on the tunnel, upstream never sees it.
	_, is, body = wiringConnect(t, srv, pool, u.Host, wiringTestToken)
	if is != http.StatusForbidden {
		t.Fatalf("broken persistence: inner status = %d, want 403 fail-closed (body %q)", is, body)
	}
	if strings.Contains(body, "ok GET") {
		t.Fatalf("request was forwarded despite broken audit persistence: %q", body)
	}
	// And the refusal itself is audited as fail_closed 'audit persistence failed'.
	found := false
	for _, e := range p.Recent() {
		if e.Verdict == "fail_closed" && strings.Contains(e.Err, "audit persistence failed") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no fail_closed 'audit persistence failed' audit entry; recent=%+v", p.Recent())
	}
	if !strings.Contains(p.Metrics().Render(), `agent="test-agent",verdict="fail_closed"`) {
		t.Fatalf("fail_closed verdict not recorded in labeled metrics:\n%s", p.Metrics().Render())
	}
}

// TestStrictAuditInactiveWithoutPersistence: without a persist file the
// guard must never trip (strict only activates with persistence configured).
func TestStrictAuditInactiveWithoutPersistence(t *testing.T) {
	up := wiringUpstream(t)
	u, _ := url.Parse(up.URL)
	_, srv, pool := wiringProxy(t, mustPort(t, u.Host), "", 0)
	for i := 0; i < 2; i++ {
		_, is, body := wiringConnect(t, srv, pool, u.Host, wiringTestToken)
		if is != http.StatusOK || !strings.Contains(body, "ok GET") {
			t.Fatalf("no-persistence flow #%d: inner=%d body=%q", i, is, body)
		}
	}
}

// TestStrictAuditUnopenablePersistFileFailsAtBoot: a persist path that
// cannot be created still fails closed at boot (pre-existing behaviour,
// pinned here because the strict wiring lives in the same block).
func TestStrictAuditUnopenablePersistFileFailsAtBoot(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		ListenAddr:             "127.0.0.1:0",
		AdminAddr:              "127.0.0.1:0",
		AllowedConnectPorts:    []int{443},
		MaxBodyBytes:           1 << 20,
		UpstreamTimeoutSeconds: 5,
		AllowPrivateNetworks:   true,
		Audit:                  config.AuditConfig{PersistFile: filepath.Join(blocker, "audit.jsonl")},
		Policy:                 policy.Set{Agents: []policy.Agent{{Name: "a", Token: wiringTestToken}}},
	}
	if _, err := New(cfg, io.Discard); err == nil {
		t.Fatal("New with unopenable persist file must fail closed at boot")
	}
}
