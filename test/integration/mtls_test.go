package proxy_test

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
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/egressguard/egressguard/internal/config"
	"github.com/egressguard/egressguard/internal/policy"
	"github.com/egressguard/egressguard/internal/proxy"
)

const (
	mtlsTokenA = "egtok_mtls_aaaa1111"
	mtlsTokenB = "egtok_mtls_bbbb2222"
)

// newMTLSProxy boots a proxy with mtls.required=true and a real CA file in a
// temp dir, so the per-agent client certificates are persisted to disk exactly
// as they are in the compose stack. It returns the proxy server, the CA pool the
// sandbox trusts, and the directory holding the client certs/keys.
func newMTLSProxy(t *testing.T, upPort int) (*httptest.Server, *x509.CertPool, string) {
	t.Helper()
	dir := t.TempDir()
	cfg := &config.Config{
		ListenAddr:                 "127.0.0.1:0",
		AdminAddr:                  "127.0.0.1:0",
		CAFile:                     filepath.Join(dir, "ca.pem"),
		AllowedConnectPorts:        []int{443, upPort},
		MaxBodyBytes:               1 << 20,
		UpstreamTimeoutSeconds:     5,
		AllowPrivateNetworks:       true,
		UpstreamInsecureSkipVerify: true,
		MTLS:                       config.MTLSConfig{Required: true},
		Policy: policy.Set{Agents: []policy.Agent{
			{Name: "agent-a", Token: mtlsTokenA, Rules: []policy.Rule{{
				Domains: []string{"127.0.0.1"}, Ports: []int{443, upPort}, Methods: []string{"GET"},
			}}},
			{Name: "agent-b", Token: mtlsTokenB, Rules: []policy.Rule{{
				Domains: []string{"127.0.0.1"}, Ports: []int{443, upPort}, Methods: []string{"GET"},
			}}},
		}},
	}
	p, err := proxy.New(cfg, io.Discard)
	if err != nil {
		t.Fatalf("proxy.New: %v", err)
	}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	return srv, p.CAPool(), dir
}

func loadClientCert(t *testing.T, dir, agent string) *tls.Certificate {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(
		filepath.Join(dir, agent, "cert.pem"),
		filepath.Join(dir, agent, "key.pem"),
	)
	if err != nil {
		t.Fatalf("load client cert for %s: %v", agent, err)
	}
	return &cert
}

// mtlsConnect performs CONNECT with the given token, then a TLS handshake that
// presents clientCert (nil for none). It returns the CONNECT status code and the
// handshake error (nil on a successful handshake).
func mtlsConnect(t *testing.T, srv *httptest.Server, pool *x509.CertPool, target, token string, clientCert *tls.Certificate) (int, error) {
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
		return connectResp.StatusCode, nil
	}

	host, _, _ := net.SplitHostPort(target)
	// Pin TLS 1.2 so a rejected client certificate fails inside Handshake():
	// in TLS 1.3 the client can consider the handshake complete before the
	// server's alert arrives, which would make the negative tests flaky.
	tcfg := &tls.Config{
		RootCAs:    pool,
		ServerName: host,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
	if clientCert != nil {
		tcfg.Certificates = []tls.Certificate{*clientCert}
	}
	tconn := tls.Client(conn, tcfg)
	if err := tconn.Handshake(); err != nil {
		return connectResp.StatusCode, err
	}
	defer tconn.Close()

	fmt.Fprintf(tconn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", target)
	resp, err := http.ReadResponse(bufio.NewReader(tconn), nil)
	if err != nil {
		return connectResp.StatusCode, err
	}
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return connectResp.StatusCode, fmt.Errorf("upstream status %d: %s", resp.StatusCode, body)
	}
	return connectResp.StatusCode, nil
}

func TestMTLSValidClientCertIsAllowed(t *testing.T) {
	up := newUpstream(t)
	u, _ := url.Parse(up.URL)
	srv, pool, dir := newMTLSProxy(t, mustPort(u))

	cert := loadClientCert(t, dir, "agent-a")
	status, err := mtlsConnect(t, srv, pool, u.Host, mtlsTokenA, cert)
	if err != nil {
		t.Fatalf("mTLS connect with valid cert: %v", err)
	}
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", status)
	}
}

func TestMTLSMissingClientCertIsRejected(t *testing.T) {
	up := newUpstream(t)
	u, _ := url.Parse(up.URL)
	srv, pool, _ := newMTLSProxy(t, mustPort(u))

	// CONNECT itself succeeds (200); the TLS handshake must then fail because
	// no client certificate was presented.
	status, err := mtlsConnect(t, srv, pool, u.Host, mtlsTokenA, nil)
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200 (rejection happens at TLS)", status)
	}
	if err == nil {
		t.Fatal("TLS handshake succeeded without a client certificate, want failure")
	}
}

func TestMTLSWrongAgentCertIsRejected(t *testing.T) {
	up := newUpstream(t)
	u, _ := url.Parse(up.URL)
	srv, pool, dir := newMTLSProxy(t, mustPort(u))

	// Present agent-b's valid certificate while authenticating as agent-a: the
	// chain is valid but the identity binding must reject it.
	certB := loadClientCert(t, dir, "agent-b")
	status, err := mtlsConnect(t, srv, pool, u.Host, mtlsTokenA, certB)
	if status != http.StatusOK {
		t.Fatalf("CONNECT status = %d, want 200", status)
	}
	if err == nil {
		t.Fatal("TLS handshake succeeded with a mismatched client certificate, want failure")
	}
}
