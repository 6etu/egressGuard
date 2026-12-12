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
	"sync"
	"testing"
	"time"

	"github.com/egressguard/egressguard/internal/broker"
	"github.com/egressguard/egressguard/internal/config"
	"github.com/egressguard/egressguard/internal/policy"
	"github.com/egressguard/egressguard/internal/proxy"
)

const (
	brokerToken = "egtok_broker_0123456789"
	placeholder = broker.PlaceholderPrefix + "gh"
	realSecret  = "s3cr3t-real-token"
)

// lockedBuffer is a bytes.Buffer safe for concurrent Write (the proxy logs from
// its own goroutine after writing the response) and String (the test goroutine).
// The proxy writes the audit line after the response, so tests must wait for the
// entry rather than read a plain buffer immediately (which raced and read empty).
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// waitAudit waits (bounded) until the proxy has written at least one audit line.
func waitAudit(t *testing.T, buf *lockedBuffer) string {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		s := buf.String()
		if strings.Contains(s, `"verdict"`) || time.Now().After(deadline) {
			return s
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// echoUpstream reports the Authorization header and body it received.
func echoUpstream(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "auth=%s body=%s", r.Header.Get("Authorization"), string(b))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// okUpstream returns a fixed non-secret body and records the Authorization it
// received, so a test can prove substitution without the response echoing the
// secret (which the proxy now blocks fail-closed).
func okUpstream(t *testing.T, gotAuth *lockedBuffer) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = gotAuth.Write([]byte(r.Header.Get("Authorization")))
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func brokerProxy(t *testing.T, upPort int, auditBuf *lockedBuffer) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		ListenAddr:                 "127.0.0.1:0",
		AdminAddr:                  "127.0.0.1:0",
		AllowedConnectPorts:        []int{443, upPort},
		MaxBodyBytes:               1 << 20,
		UpstreamTimeoutSeconds:     5,
		AllowPrivateNetworks:       true,
		UpstreamInsecureSkipVerify: true,
		Broker: config.BrokerConfig{
			Enabled:       true,
			MasterKeyFile: dir + "/master.key",
			VaultFile:     dir + "/vault.json",
			Bindings: []broker.Binding{{
				ID: "gh", Agent: "broker-agent", Host: "127.0.0.1",
				Path: "/allowed", Methods: []string{"GET", "POST"},
				Header: "Authorization", Placeholder: placeholder, SecretID: "gh_token",
			}},
		},
		Policy: policy.Set{Agents: []policy.Agent{{
			Name: "broker-agent", Token: brokerToken,
			Rules: []policy.Rule{{Domains: []string{"127.0.0.1"}, Ports: []int{443, upPort}}},
		}}},
	}
	key, err := broker.LoadOrCreateKey(cfg.Broker.MasterKeyFile)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	vault, err := broker.LoadVault(cfg.Broker.VaultFile)
	if err != nil {
		t.Fatalf("vault: %v", err)
	}
	if err := vault.Put(key, "gh_token", realSecret); err != nil {
		t.Fatalf("put: %v", err)
	}
	b, err := broker.New(cfg.Broker.Bindings, &broker.FileProvider{Vault: vault, Key: key})
	if err != nil {
		t.Fatalf("broker.New: %v", err)
	}
	p, err := proxy.New(cfg, auditBuf)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	p.SetBroker(b)
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv, p.CAPool()
}

// connectBody drives CONNECT + one request with headers and a body.
func connectBody(t *testing.T, srv *httptest.Server, pool *x509.CertPool, target, method, path string,
	headers map[string]string, body string) (int, string) {
	t.Helper()
	proxyAddr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.DialTimeout("tcp", proxyAddr, 5*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nX-EgressGuard-Agent: %s\r\n\r\n",
		target, target, brokerToken)
	br := bufio.NewReader(conn)
	cres, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("CONNECT: %v", err)
	}
	if cres.StatusCode != http.StatusOK {
		return cres.StatusCode, ""
	}
	host, _, _ := net.SplitHostPort(target)
	tconn := tls.Client(conn, &tls.Config{RootCAs: pool, ServerName: host, NextProtos: []string{"http/1.1"}})
	if err := tconn.Handshake(); err != nil {
		t.Fatalf("handshake: %v", err)
	}
	var req strings.Builder
	fmt.Fprintf(&req, "%s %s HTTP/1.1\r\nHost: %s\r\n", method, path, target)
	for k, v := range headers {
		fmt.Fprintf(&req, "%s: %s\r\n", k, v)
	}
	fmt.Fprintf(&req, "Content-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
	if _, err := tconn.Write([]byte(req.String())); err != nil {
		t.Fatalf("write: %v", err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tconn), nil)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestBrokerSubstitutesOnBoundDestination(t *testing.T) {
	gotAuth := &lockedBuffer{}
	up := okUpstream(t, gotAuth)
	u, _ := url.Parse(up.URL)
	auditBuf := &lockedBuffer{}
	srv, pool := brokerProxy(t, mustPort(u), auditBuf)

	status, body := connectBody(t, srv, pool, u.Host, "GET", "/allowed",
		map[string]string{"Authorization": "Bearer " + placeholder}, "")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", status, body)
	}
	if !strings.Contains(gotAuth.String(), "Bearer "+realSecret) {
		t.Fatalf("upstream saw auth %q, want the real secret", gotAuth.String())
	}
	if strings.Contains(body, realSecret) {
		t.Fatalf("response echoed the secret: %q", body)
	}
	log := waitAudit(t, auditBuf)
	if strings.Contains(log, realSecret) {
		t.Fatal("audit log leaked the secret")
	}
	if strings.Contains(log, placeholder) {
		t.Fatal("audit log leaked the placeholder")
	}
}

func TestBrokerDeniesPlaceholderOnUnboundDestination(t *testing.T) {
	up := echoUpstream(t)
	u, _ := url.Parse(up.URL)
	auditBuf := &lockedBuffer{}
	srv, pool := brokerProxy(t, mustPort(u), auditBuf)

	// Path is allowlisted by policy but not bound to the placeholder.
	status, body := connectBody(t, srv, pool, u.Host, "GET", "/other",
		map[string]string{"Authorization": "Bearer " + placeholder}, "")
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %q)", status, body)
	}
	log := waitAudit(t, auditBuf)
	if !strings.Contains(log, `"verdict":"deny_placeholder"`) {
		t.Fatalf("audit missing deny_placeholder: %s", log)
	}
	if strings.Contains(log, realSecret) || strings.Contains(log, placeholder) {
		t.Fatalf("audit leaked credential material: %s", log)
	}
}

func TestBrokerQueryStringNotLogged(t *testing.T) {
	up := okUpstream(t, &lockedBuffer{})
	u, _ := url.Parse(up.URL)
	auditBuf := &lockedBuffer{}
	srv, pool := brokerProxy(t, mustPort(u), auditBuf)

	const urlSecret = "url-secret-must-not-appear"
	status, body := connectBody(t, srv, pool, u.Host, "GET",
		"/allowed?token="+urlSecret,
		map[string]string{"Authorization": "Bearer " + placeholder}, "")
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %q)", status, body)
	}
	log := waitAudit(t, auditBuf)
	if strings.Contains(log, urlSecret) {
		t.Fatalf("audit log leaked the query-string secret: %s", log)
	}
	if !strings.Contains(log, `"query_sha256":"`) {
		t.Fatalf("audit missing query_sha256: %s", log)
	}
	if strings.Contains(log, realSecret) || strings.Contains(log, placeholder) {
		t.Fatalf("audit leaked credential material: %s", log)
	}
}

func TestBrokerDeniesPlaceholderInBodyOnUnboundPath(t *testing.T) {
	up := okUpstream(t, &lockedBuffer{})
	u, _ := url.Parse(up.URL)
	auditBuf := &lockedBuffer{}
	srv, pool := brokerProxy(t, mustPort(u), auditBuf)

	status, _ := connectBody(t, srv, pool, u.Host, "POST", "/allowed",
		map[string]string{"Content-Type": "application/json"},
		`{"note":"`+placeholder+`"}`)
	// Bound path and method, so this one is substituted, not denied.
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if strings.Contains(waitAudit(t, auditBuf), realSecret) {
		t.Fatal("audit log leaked the secret")
	}
}

func TestBrokerEchoedSecretFailsClosed(t *testing.T) {
	// Upstream echoes the Authorization header (the substituted secret).
	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "echo: %s", r.Header.Get("Authorization"))
	}))
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	auditBuf := &lockedBuffer{}
	srv, pool := brokerProxy(t, mustPort(u), auditBuf)

	status, _ := connectBody(t, srv, pool, u.Host, "GET", "/allowed",
		map[string]string{"Authorization": "Bearer " + placeholder}, "")
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502 (echo fail-closed)", status)
	}
	log := waitAudit(t, auditBuf)
	if !strings.Contains(log, "echo_detected") {
		t.Fatalf("audit missing echo_detected: %s", log)
	}
	if strings.Contains(log, realSecret) || strings.Contains(log, placeholder) {
		t.Fatalf("audit leaked credential material: %s", log)
	}
}
