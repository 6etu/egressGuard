package proxy_test

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/egressguard/egressguard/internal/config"
	"github.com/egressguard/egressguard/internal/policy"
	"github.com/egressguard/egressguard/internal/proxy"
)

const testToken = "egtok_test_0123456789"

// newUpstream starts a TLS origin that echoes the request it received.
func newUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "ok %s %s %s", r.Method, r.Host, string(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// newProxy boots the proxy in-process with private-network access enabled so
// the loopback test upstream is reachable (SSRF guard is exercised separately).
func newProxy(t *testing.T, rules []policy.Rule, upPort int) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	cfg := &config.Config{
		ListenAddr:             "127.0.0.1:0",
		AdminAddr:              "127.0.0.1:0",
		CAFile:                 "",
		AllowedConnectPorts:    []int{443, upPort},
		MaxBodyBytes:           1 << 20,
		UpstreamTimeoutSeconds: 5,
		AllowPrivateNetworks:   true,
		// The httptest origin uses a self-signed certificate.
		UpstreamInsecureSkipVerify: true,
		Policy: policy.Set{Agents: []policy.Agent{{
			Name: "test-agent", Token: testToken, Rules: rules,
		}}},
	}
	p, err := proxy.New(cfg, io.Discard)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv, p.CAPool()
}

// connect performs CONNECT then one HTTP request through the MITM tunnel.
// It deliberately does NOT honour HTTP_PROXY: the tunnel is dialled by hand,
// like a client that trusts the proxy configuration.
func connect(t *testing.T, proxySrv *httptest.Server, pool *x509.CertPool, target, method, path string) (int, string) {
	t.Helper()
	proxyAddr := strings.TrimPrefix(proxySrv.URL, "http://")

	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n%s: %s\r\n\r\n",
		target, target, "X-EgressGuard-Agent", testToken)
	br := bufio.NewReader(conn)
	connectResp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if connectResp.StatusCode != http.StatusOK {
		return connectResp.StatusCode, ""
	}

	host, _, _ := net.SplitHostPort(target)
	tconn := tls.Client(conn, &tls.Config{RootCAs: pool, ServerName: host, NextProtos: []string{"http/1.1"}})
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("tls handshake: %v", err)
	}
	fmt.Fprintf(tconn, "%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", method, path, target)
	resp, err := http.ReadResponse(bufio.NewReader(tconn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestAllowedRequestIsForwarded(t *testing.T) {
	up := newUpstream(t)
	u, _ := url.Parse(up.URL)
	rules := []policy.Rule{{Domains: []string{"127.0.0.1"}, Ports: []int{443, mustPort(u)}, Methods: []string{"GET"}}}
	srv, pool := newProxy(t, rules, mustPort(u))

	status, body := connect(t, srv, pool, u.Host, "GET", "/hello")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", status, body)
	}
	if !strings.Contains(body, "ok GET") {
		t.Fatalf("body = %q, want upstream echo", body)
	}
}

func TestUnknownDomainIsDeniedAtConnect(t *testing.T) {
	up := newUpstream(t)
	u, _ := url.Parse(up.URL)
	rules := []policy.Rule{{Domains: []string{"api.github.com"}, Ports: []int{443, mustPort(u)}}}
	srv, pool := newProxy(t, rules, mustPort(u))

	status, _ := connect(t, srv, pool, u.Host, "GET", "/")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
}

func TestMethodNotAllowedIsDenied(t *testing.T) {
	up := newUpstream(t)
	u, _ := url.Parse(up.URL)
	rules := []policy.Rule{{Domains: []string{"127.0.0.1"}, Ports: []int{443, mustPort(u)}, Methods: []string{"GET"}}}
	srv, pool := newProxy(t, rules, mustPort(u))

	status, _ := connect(t, srv, pool, u.Host, "POST", "/x")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for POST", status)
	}
}

func TestWildcardMatchesSubdomainsOnly(t *testing.T) {
	rules := []policy.Rule{{Domains: []string{"*.example.com"}, Ports: []int{443}}}
	set := &policy.Set{Agents: []policy.Agent{{Name: "a", Token: "t", Rules: rules}}}
	ag, _ := set.AgentByToken("t")

	if _, ok := set.Match(ag, "api.example.com", 443, "GET"); !ok {
		t.Fatal("api.example.com should match *.example.com")
	}
	if _, ok := set.Match(ag, "example.com", 443, "GET"); ok {
		t.Fatal("apex example.com must NOT match *.example.com")
	}
	if _, ok := set.Match(ag, "evil.example.com.attacker.tld", 443, "GET"); ok {
		t.Fatal("suffix confusion must not match")
	}
}

func TestClearTextIsRefused(t *testing.T) {
	up := newUpstream(t)
	u, _ := url.Parse(up.URL)
	rules := []policy.Rule{{Domains: []string{"127.0.0.1"}, Ports: []int{443, mustPort(u)}}}
	srv, _ := newProxy(t, rules, mustPort(u))

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("cleartext GET: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400 for cleartext", resp.StatusCode)
	}
}

func TestNonAllowedConnectPortIsDenied(t *testing.T) {
	up := newUpstream(t)
	u, _ := url.Parse(up.URL)
	rules := []policy.Rule{{Domains: []string{"127.0.0.1"}, Ports: []int{443, mustPort(u)}}}
	srv, pool := newProxy(t, rules, mustPort(u))

	// 8443 is not in allowed_connect_ports.
	status, _ := connect(t, srv, pool, "127.0.0.1:8443", "GET", "/")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for port 8443", status)
	}
}

func TestUnknownAgentTokenIsDenied(t *testing.T) {
	up := newUpstream(t)
	u, _ := url.Parse(up.URL)
	rules := []policy.Rule{{Domains: []string{"127.0.0.1"}, Ports: []int{443, mustPort(u)}}}
	srv, _ := newProxy(t, rules, mustPort(u))

	proxyAddr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-EgressGuard-Agent: wrong\r\n\r\n", u.Host, u.Host)
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 for unknown token", resp.StatusCode)
	}
}

// TestHTTP2UpstreamDoesNotHangClient is the regression test for the CI hang:
// the proxy negotiated HTTP/2 with the upstream, then wrote that response
// verbatim to an HTTP/1.1 client. An h2 response carries no Content-Length
// and its status line is "HTTP/2.0", so the client could never tell that the
// body had ended and waited for a connection close that keep-alive never sent.
func TestHTTP2UpstreamDoesNotHangClient(t *testing.T) {
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("h2-body"))
		// Flush before returning so the server cannot add a Content-Length:
		// this is the framing-less shape an h2 upstream presents.
		w.(http.Flusher).Flush()
	}))
	up.EnableHTTP2 = true
	up.StartTLS()
	t.Cleanup(up.Close)

	u, _ := url.Parse(up.URL)
	rules := []policy.Rule{{Domains: []string{"127.0.0.1"}, Ports: []int{443, mustPort(u)}, Methods: []string{"GET"}}}
	srv, pool := newProxy(t, rules, mustPort(u))

	proxyAddr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-EgressGuard-Agent: %s\r\n\r\n",
		u.Host, u.Host, testToken)
	connectResp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if connectResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", connectResp.StatusCode)
	}

	host, _, _ := net.SplitHostPort(u.Host)
	tconn := tls.Client(conn, &tls.Config{RootCAs: pool, ServerName: host, NextProtos: []string{"http/1.1"}})
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("tls handshake: %v", err)
	}
	fmt.Fprintf(tconn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", u.Host)
	resp, err := http.ReadResponse(bufio.NewReader(tconn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	if resp.ProtoMajor != 1 {
		t.Fatalf("client saw %s, want HTTP/1.1: the proxy leaked the upstream protocol", resp.Proto)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v (response left unframed; the client would hang)", err)
	}
	if string(body) != "h2-body" {
		t.Fatalf("body = %q, want %q", body, "h2-body")
	}
}

// recordConn keeps a copy of everything the TLS client reads from the server,
// so a test can inspect the records the TLS stack would otherwise consume.
type recordConn struct {
	net.Conn
	buf bytes.Buffer
}

func (c *recordConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.buf.Write(p[:n])
	}
	return n, err
}

// hasAlertAfterData reports whether the server sent a TLS alert record after
// the application data. Post-handshake alerts are encrypted in TLS 1.2, so the
// payload cannot be decoded without the session keys: the record type is the
// observable signal. A graceful close always emits exactly one alert
// (close_notify); a bare TCP close emits none, which is the bug this catches.
func hasAlertAfterData(stream []byte) bool {
	sawData, sawAlert := false, false
	for len(stream) >= 5 {
		typ := stream[0]
		n := int(stream[3])<<8 | int(stream[4])
		if len(stream) < 5+n {
			return false
		}
		switch typ {
		case 23:
			sawData = true
		case 21:
			if sawData {
				sawAlert = true
			}
		}
		stream = stream[5+n:]
	}
	return sawAlert
}

// TestUpstreamConnectionCloseSendsCloseNotify is the regression test for the
// missing close_notify: when the upstream answers with Connection: close, the
// proxy returns right after writing the response. Closing the raw TCP conn
// instead of the TLS conn skips close_notify, and strict clients (curl with
// OpenSSL, schannel) report "unexpected eof" even though the HTTP response was
// complete. Go's own TLS client tolerates the truncation, so this test checks
// the wire, not the client's error.
func TestUpstreamConnectionCloseSendsCloseNotify(t *testing.T) {
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Connection", "close")
		_, _ = w.Write([]byte("closed-body"))
	}))
	t.Cleanup(up.Close)

	u, _ := url.Parse(up.URL)
	rules := []policy.Rule{{Domains: []string{"127.0.0.1"}, Ports: []int{443, mustPort(u)}, Methods: []string{"GET"}}}
	srv, pool := newProxy(t, rules, mustPort(u))

	proxyAddr := strings.TrimPrefix(srv.URL, "http://")
	raw, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))

	fmt.Fprintf(raw, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-EgressGuard-Agent: %s\r\n\r\n",
		u.Host, u.Host, testToken)
	connectResp, err := http.ReadResponse(bufio.NewReader(raw), nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	if connectResp.StatusCode != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", connectResp.StatusCode)
	}

	host, _, _ := net.SplitHostPort(u.Host)
	rc := &recordConn{Conn: raw}
	tconn := tls.Client(rc, &tls.Config{
		RootCAs:    pool,
		ServerName: host,
		MaxVersion: tls.VersionTLS12,
	})
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("tls handshake: %v", err)
	}
	fmt.Fprintf(tconn, "GET / HTTP/1.1\r\nHost: %s\r\n\r\n", u.Host)
	resp, err := http.ReadResponse(bufio.NewReader(tconn), nil)
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if string(body) != "closed-body" {
		t.Fatalf("body = %q, want %q", body, "closed-body")
	}
	// Drain until EOF so the server's close_notify record is actually read.
	_, _ = io.Copy(io.Discard, tconn)
	_ = tconn.Close()

	if !hasAlertAfterData(rc.buf.Bytes()) {
		types := make([]string, 0, 8)
		s := rc.buf.Bytes()
		for len(s) >= 5 {
			n := int(s[3])<<8 | int(s[4])
			if len(s) < 5+n {
				break
			}
			types = append(types, fmt.Sprintf("type=%d len=%d", s[0], n))
			s = s[5+n:]
		}
		t.Fatalf("proxy closed the tunnel without a TLS alert: strict clients report unexpected eof (records: %v)", types)
	}
}

func mustPort(u *url.URL) int {
	p := u.Port()
	if p == "" {
		return 443
	}
	var n int
	_, _ = fmt.Sscanf(p, "%d", &n)
	return n
}
