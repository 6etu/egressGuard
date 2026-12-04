// Package certcache mints the internal CA at boot and short-lived leaf
// certificates per SNI host. Nothing is trusted from the sandbox: the CA key
// never leaves the proxy process (or the sealed file, 0600).
package certcache

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	caTTL     = 10 * 365 * 24 * time.Hour
	leafBack  = 1 * time.Hour
	leafAhead = 24 * time.Hour
)

type leaf struct {
	cert *tls.Certificate
	exp  time.Time
}

// Cache is a concurrency-safe CA + leaf certificate cache.
type Cache struct {
	mu     sync.Mutex
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte
	leaves map[string]*leaf
	max    int
	ttl    time.Duration
}

// New loads the CA from caFile when present, otherwise generates one and
// persists it (private key 0600, public cert 0644) so restarts keep the same
// trust root. The split lets a sandbox running as a different uid read the
// public cert from a shared volume without ever seeing the key.
func New(caFile string, maxEntries int, ttl time.Duration) (*Cache, error) {
	if maxEntries <= 0 {
		maxEntries = 256
	}
	if ttl <= 0 {
		ttl = leafAhead
	}
	c := &Cache{leaves: map[string]*leaf{}, max: maxEntries, ttl: ttl}
	if caFile != "" {
		if err := c.load(caFile); err == nil {
			return c, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("load CA %s: %w", caFile, err)
		}
		if err := c.generate(); err != nil {
			return nil, err
		}
		if err := c.persist(caFile); err != nil {
			return nil, err
		}
		return c, nil
	}
	if err := c.generate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Cache) generate() error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "EgressGuard Internal CA", Organization: []string{"EgressGuard"}},
		NotBefore:             now.Add(-leafBack),
		NotAfter:              now.Add(caTTL),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	c.ca, c.caKey = ca, key
	c.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return nil
}

func (c *Cache) load(path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	// Deployments created before the cert/key split persisted the public cert
	// as 0600, which the lower-privileged sandbox uid cannot read. Widen it
	// best-effort: a read-only CA mount must not stop the proxy from booting,
	// and the key is the only part that has to stay secret.
	if fi, statErr := os.Stat(path); statErr == nil && fi.Mode().Perm()&0o044 == 0 {
		_ = os.Chmod(path, 0o644)
	}
	c.caPEM = raw
	der, _ := pem.Decode(raw)
	if der == nil {
		return fmt.Errorf("no PEM block in %s", path)
	}
	ca, err := x509.ParseCertificate(der.Bytes)
	if err != nil {
		return err
	}
	kb, err := os.ReadFile(caKeyPath(path))
	if err != nil {
		return err
	}
	kd, _ := pem.Decode(kb)
	if kd == nil {
		return fmt.Errorf("no PEM block in key file")
	}
	k, err := x509.ParseECPrivateKey(kd.Bytes)
	if err != nil {
		return err
	}
	c.ca, c.caKey = ca, k
	return nil
}

func caKeyPath(caFile string) string {
	return caFile + ".key"
}

func (c *Cache) persist(caFile string) error {
	if dir := filepath.Dir(caFile); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	keyDer, err := x509.MarshalECPrivateKey(c.caKey)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer})
	if err := os.WriteFile(caKeyPath(caFile), keyPEM, 0o600); err != nil {
		return err
	}
	// The certificate is public by definition (it is the trust root the
	// sandbox installs); only the key is secret.
	return os.WriteFile(caFile, c.caPEM, 0o644)
}

// CAPool returns the trust root to hand to the sandbox (ca-certificates).
func (c *Cache) CAPool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.ca)
	return p
}

// ConfigFor returns a TLS server config presenting a leaf for host.
func (c *Cache) ConfigFor(host string) (*tls.Config, error) {
	cert, err := c.leafFor(host)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}, nil
}

func (c *Cache) leafFor(host string) (*tls.Certificate, error) {
	host = normalize(host)
	if host == "" {
		host = "localhost"
	}
	now := time.Now()

	c.mu.Lock()
	defer c.mu.Unlock()

	if l, ok := c.leaves[host]; ok && l.exp.After(now.Add(time.Minute)) {
		return l.cert, nil
	}
	if len(c.leaves) >= c.max {
		for h, l := range c.leaves {
			if l.exp.Before(now) {
				delete(c.leaves, h)
			}
		}
		if len(c.leaves) >= c.max {
			for h := range c.leaves {
				delete(c.leaves, h)
				break
			}
		}
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    now.Add(-leafBack),
		NotAfter:     now.Add(c.ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.ca, &key.PublicKey, c.caKey)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	c.leaves[host] = &leaf{cert: cert, exp: tmpl.NotAfter}
	return cert, nil
}

func normalize(h string) string {
	if len(h) > 0 && h[len(h)-1] == '.' {
		return h[:len(h)-1]
	}
	return h
}