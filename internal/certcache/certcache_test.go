package certcache

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestClientCertForIdentityAndEKU(t *testing.T) {
	c, err := New("", 0, time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cert, err := c.ClientCertFor("agent-x")
	if err != nil {
		t.Fatalf("ClientCertFor: %v", err)
	}
	if len(cert.Certificate) == 0 {
		t.Fatal("client certificate has no DER bytes")
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if got := parsed.Subject.CommonName; got != "agent-x" {
		t.Fatalf("CommonName = %q, want agent-x", got)
	}
	hasClientAuth := false
	for _, eku := range parsed.ExtKeyUsage {
		if eku == x509.ExtKeyUsageClientAuth {
			hasClientAuth = true
		}
	}
	if !hasClientAuth {
		t.Fatal("client certificate is missing the clientAuth extended key usage")
	}
	// It must chain to the internal CA under clientAuth semantics.
	if _, err := parsed.Verify(x509.VerifyOptions{
		Roots:     c.CAPool(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		t.Fatalf("verify against internal CA: %v", err)
	}
	// Second call is served from the cache (same DER bytes).
	again, err := c.ClientCertFor("agent-x")
	if err != nil {
		t.Fatalf("ClientCertFor (cached): %v", err)
	}
	if string(again.Certificate[0]) != string(cert.Certificate[0]) {
		t.Fatal("client certificate was not cached")
	}
}

func TestPersistClientCert(t *testing.T) {
	dir := t.TempDir()
	c, err := New(filepath.Join(dir, "ca.pem"), 0, time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	certPath, keyPath, err := c.PersistClientCert(dir, "agent-y")
	if err != nil {
		t.Fatalf("PersistClientCert: %v", err)
	}
	if certPath == "" || keyPath == "" {
		t.Fatal("expected non-empty cert and key paths")
	}

	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	if block, _ := pem.Decode(certPEM); block == nil {
		t.Fatal("cert file is not valid PEM")
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		t.Fatal("key file is not valid PEM")
	}
	if _, err := x509.ParseECPrivateKey(block.Bytes); err != nil {
		t.Fatalf("key does not parse as EC: %v", err)
	}

	// The key must be group-readable (0640) but never world-readable, and the
	// cert public (0644). POSIX modes are meaningless on Windows, so skip there.
	if runtime.GOOS != "windows" {
		// The per-agent sub-directory must be group-traversable (0750) so the
		// sandbox (supplementary group) can reach its own cert/key.
		if di, err := os.Stat(filepath.Dir(certPath)); err == nil {
			if perm := di.Mode().Perm(); perm != 0o750 {
				t.Fatalf("sub-dir mode = %o, want 750", perm)
			}
		}
		fi, err := os.Stat(keyPath)
		if err != nil {
			t.Fatalf("stat key: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o640 {
			t.Fatalf("key mode = %o, want 640", perm)
		}
		if fi, err := os.Stat(certPath); err == nil {
			if perm := fi.Mode().Perm(); perm != 0o644 {
				t.Fatalf("cert mode = %o, want 644", perm)
			}
		}
	}
}

func TestPersistClientCertInMemory(t *testing.T) {
	c, err := New("", 0, time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	certPath, keyPath, err := c.PersistClientCert("", "agent-z")
	if err != nil {
		t.Fatalf("PersistClientCert: %v", err)
	}
	if certPath != "" || keyPath != "" {
		t.Fatalf("expected empty paths for in-memory CA, got %q and %q", certPath, keyPath)
	}
}

func TestSafeName(t *testing.T) {
	cases := map[string]string{
		"demo-agent": "demo-agent",
		"a/b":        "a_b",
		"..":         "..",
		"":           "_",
		"weird name": "weird_name",
	}
	for in, want := range cases {
		if got := safeName(in); got != want {
			t.Fatalf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClientCertRenewReusesKey(t *testing.T) {
	dir := t.TempDir()
	c, err := New(filepath.Join(dir, "ca.pem"), 0, time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	certPath1, keyPath1, err := c.PersistClientCert(dir, "agent-r")
	if err != nil {
		t.Fatalf("persist: %v", err)
	}
	cert1, err := os.ReadFile(certPath1)
	if err != nil {
		t.Fatalf("read cert: %v", err)
	}
	key1, err := os.ReadFile(keyPath1)
	if err != nil {
		t.Fatalf("read key: %v", err)
	}

	// Force a renewal, exactly what the background renewer does at ttl/2.
	certPath2, keyPath2, err := c.publishClientCert(dir, "agent-r", true)
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	cert2, err := os.ReadFile(certPath2)
	if err != nil {
		t.Fatalf("read renewed cert: %v", err)
	}
	key2, err := os.ReadFile(keyPath2)
	if err != nil {
		t.Fatalf("read renewed key: %v", err)
	}

	if string(cert1) == string(cert2) {
		t.Fatal("renewal did not issue a new certificate")
	}
	if string(key1) != string(key2) {
		t.Fatal("renewal changed the key pair; the on-disk cert/key would disagree during the swap")
	}
}

func TestPersistClientCertCombined(t *testing.T) {
	dir := t.TempDir()
	c, err := New(filepath.Join(dir, "ca.pem"), 0, time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if _, _, err := c.PersistClientCert(dir, "agent-c"); err != nil {
		t.Fatalf("persist: %v", err)
	}
	clientPath := filepath.Join(dir, "agent-c", "client.pem")
	data, err := os.ReadFile(clientPath)
	if err != nil {
		t.Fatalf("read client.pem: %v", err)
	}
	// Certificate first, then the key, in a single PEM file.
	block1, rest := pem.Decode(data)
	if block1 == nil || block1.Type != "CERTIFICATE" {
		t.Fatalf("first PEM block = %v, want CERTIFICATE", block1)
	}
	block2, _ := pem.Decode(rest)
	if block2 == nil || block2.Type != "EC PRIVATE KEY" {
		t.Fatalf("second PEM block = %v, want EC PRIVATE KEY", block2)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(clientPath)
		if err != nil {
			t.Fatalf("stat client.pem: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o640 {
			t.Fatalf("client.pem mode = %o, want 640", perm)
		}
	}
}