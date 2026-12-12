package certcache

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
		"..":         "_",
		".":          "_",
		"":           "_",
		"weird name": "weird_name",
	}
	for in, want := range cases {
		if got := safeName(in); got != want {
			t.Fatalf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestClientCertRotation(t *testing.T) {
	c, err := New("", 0, time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cert1, err := c.ClientCertFor("agent-r")
	if err != nil {
		t.Fatalf("ClientCertFor: %v", err)
	}
	key1 := cert1.PrivateKey.(*ecdsa.PrivateKey)
	if !c.AcceptClientKey("agent-r", &key1.PublicKey) {
		t.Fatal("current key not accepted")
	}

	// Force a rotation, exactly what the background renewer does at ttl/2.
	cert2, err := c.clientCert("agent-r", true)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	key2 := cert2.PrivateKey.(*ecdsa.PrivateKey)
	if key1.D.Cmp(key2.D) == 0 {
		t.Fatal("rotation did not change the key pair")
	}
	if !c.AcceptClientKey("agent-r", &key2.PublicKey) {
		t.Fatal("new key not accepted")
	}
	if !c.AcceptClientKey("agent-r", &key1.PublicKey) {
		t.Fatal("previous key not accepted during the grace window")
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if c.AcceptClientKey("agent-r", &other.PublicKey) {
		t.Fatal("an unknown key was accepted")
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

func TestClientCertSAN(t *testing.T) {
	c, err := New("", 0, time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	cert, err := c.ClientCertFor("agent-s")
	if err != nil {
		t.Fatalf("ClientCertFor: %v", err)
	}
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(parsed.DNSNames) != 1 || parsed.DNSNames[0] != "agent-s" {
		t.Fatalf("SAN = %v, want [agent-s]", parsed.DNSNames)
	}
	if parsed.Subject.CommonName != "agent-s" {
		t.Fatalf("CN = %q, want agent-s", parsed.Subject.CommonName)
	}
}

func TestClientCertRejectsInvalidAgentID(t *testing.T) {
	c, err := New("", 0, time.Hour)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	for _, bad := range []string{"", "Demo-Agent", "a_b", "a b", "a/b", strings.Repeat("a", 65)} {
		if _, err := c.ClientCertFor(bad); err == nil {
			t.Fatalf("expected invalid agent id %q to be rejected", bad)
		}
	}
}
