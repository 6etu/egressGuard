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
	"strings"
	"sync"
	"time"

	"github.com/egressguard/egressguard/internal/policy"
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

// clientKeyGrace is how long the previous client key stays accepted after a
// rotation, so in-flight and just-started connections are not cut. A stolen key
// is therefore usable for at most this window after the next rotation.
const clientKeyGrace = 5 * time.Minute

type prevClientKey struct {
	pub *ecdsa.PublicKey
	exp time.Time
}

// Cache is a concurrency-safe CA + leaf certificate cache.
type Cache struct {
	mu     sync.Mutex
	ca     *x509.Certificate
	caKey  *ecdsa.PrivateKey
	caPEM  []byte
	leaves map[string]*leaf
	// clients caches the per-agent client certificates used for mutual TLS.
	// They are signed by the same internal CA the sandbox trusts, so the proxy
	// can verify them without any third-party root.
	clients map[string]*leaf
	// clientPrev holds the previous public key per agent during the rotation
	// grace window, so a client that still has the old key can finish.
	clientPrev map[string]prevClientKey
	max        int
	ttl        time.Duration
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
	c := &Cache{leaves: map[string]*leaf{}, clients: map[string]*leaf{}, clientPrev: map[string]prevClientKey{}, max: maxEntries, ttl: ttl}
	if caFile != "" {
		err := c.load(caFile)
		if err == nil {
			return c, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("load CA %s: %w", caFile, err)
		}
		// ErrNotExist from load means the cert file itself is absent. Only
		// generate a fresh root when BOTH files are absent: if the cert is
		// missing but the key exists, or vice versa, the deployment is
		// broken and must fail closed instead of silently minting a new
		// trust root that sandboxes will not trust (or worse, will).
		if _, serr := os.Stat(caKeyPath(caFile)); serr == nil {
			return nil, fmt.Errorf("load CA %s: certificate missing but key file %s exists: refusing to regenerate a trust root over an orphaned key", caFile, caKeyPath(caFile))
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
		MaxPathLenZero:        true,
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
	keyPath := caKeyPath(path)
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return err
	}
	// Tighten a pre-existing key file wider than 0600; refuse if possible.
	if fi, serr := os.Stat(keyPath); serr == nil && fi.Mode().Perm()&0o077 != 0 {
		if cerr := os.Chmod(keyPath, 0o600); cerr != nil {
			return fmt.Errorf("CA key %s has mode %04o and cannot be tightened: %w", keyPath, fi.Mode().Perm(), cerr)
		}
	}
	// Deployments created before the cert/key split persisted the public cert
	// as 0600, which the lower-privileged sandbox uid cannot read. Widen it
	// best-effort: a read-only CA mount must not stop the proxy from booting,
	// and the key is the only part that has to stay secret.
	if fi, statErr := os.Stat(path); statErr == nil && fi.Mode().Perm()&0o044 == 0 {
		_ = os.Chmod(path, 0o644)
	}
	der, _ := pem.Decode(raw)
	if der == nil || der.Type != "CERTIFICATE" {
		return fmt.Errorf("no CERTIFICATE PEM block in %s", path)
	}
	ca, err := x509.ParseCertificate(der.Bytes)
	if err != nil {
		return err
	}
	if !ca.IsCA || !ca.BasicConstraintsValid {
		return fmt.Errorf("%s is not a CA certificate (IsCA/BasicConstraints)", path)
	}
	now := time.Now()
	if now.Before(ca.NotBefore) || now.After(ca.NotAfter) {
		return fmt.Errorf("CA certificate in %s is outside its validity window (%s..%s)", path, ca.NotBefore, ca.NotAfter)
	}
	kd, _ := pem.Decode(kb)
	if kd == nil {
		return fmt.Errorf("no PEM block in key file")
	}
	k, err := x509.ParseECPrivateKey(kd.Bytes)
	if err != nil {
		return err
	}
	// Fail closed unless cert and key actually pair: sign a probe and verify.
	probe, perr := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "egressguard-ca-probe"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(time.Minute),
	}, ca, &k.PublicKey, k)
	if perr != nil {
		return fmt.Errorf("CA key in %s does not pair with certificate (sign failed): %w", keyPath, perr)
	}
	probeCert, perr := x509.ParseCertificate(probe)
	if perr != nil {
		return fmt.Errorf("CA probe parse: %w", perr)
	}
	if serr := probeCert.CheckSignatureFrom(ca); serr != nil {
		return fmt.Errorf("CA key in %s does not match certificate in %s: %w", keyPath, path, serr)
	}
	c.ca, c.caKey = ca, k
	// Publish only the certificate block, never the raw file: a historic
	// combined cert+key file must not leak the key into agent directories.
	c.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der.Bytes})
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
	if err := writeFileAtomic(caKeyPath(caFile), keyPEM, 0o600); err != nil {
		return err
	}
	// The certificate is public by definition (it is the trust root the
	// sandbox installs); only the key is secret. Key first, then cert: a
	// crash between the two leaves an orphaned key, which New() refuses to
	// paper over with a silent regeneration.
	return writeFileAtomic(caFile, c.caPEM, 0o644)
}

// CAPool returns the trust root to hand to the sandbox (ca-certificates).
func (c *Cache) CAPool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.ca)
	return p
}

// ConfigFor returns a TLS server config presenting a leaf for host.
func (c *Cache) ConfigFor(host string) (*tls.Config, error) {
	return c.ServerConfigFor(host, false)
}

// ServerConfigFor returns a TLS server config presenting a leaf for host. When
// requireClient is true the server also demands a client certificate signed by
// the internal CA (mutual TLS): the chain is verified against the same root the
// sandbox installs, and the caller is expected to bind the authenticated
// identity to an agent (see Proxy.handleConnect).
func (c *Cache) ServerConfigFor(host string, requireClient bool) (*tls.Config, error) {
	cert, err := c.leafFor(host)
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	}
	if requireClient {
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
		cfg.ClientCAs = c.CAPool()
	}
	return cfg, nil
}

// ClientCertFor returns a short-lived client certificate for agent, signed by
// the internal CA with the clientAuth extended key usage. The certificate
// CommonName is the agent name verbatim: agent names are not hostnames and are
// never normalised, so the proxy can compare the CN to the raw agent name. The
// proxy binds it to the token-resolved agent after the handshake. Results are
// cached until shortly before expiry.
func (c *Cache) ClientCertFor(agent string) (*tls.Certificate, error) {
	return c.clientCert(agent, false)
}

// clientCert mints a client certificate for agent. When force is false a cached
// certificate still valid for at least a minute is reused. When force is true
// (renewal) the key pair is rotated: the current key becomes the previous key
// for the grace window and a brand new key pair is issued, so a key read once
// stops authenticating shortly after the next rotation.
func (c *Cache) clientCert(agent string, force bool) (*tls.Certificate, error) {
	if agent == "" {
		return nil, errors.New("certcache: empty agent name")
	}
	if !policy.ValidAgentName(agent) {
		return nil, fmt.Errorf("certcache: invalid agent id %q (want [a-z0-9-]{1,64})", agent)
	}
	now := time.Now()

	c.mu.Lock()
	defer c.mu.Unlock()

	if l, ok := c.clients[agent]; ok {
		if !force && l.exp.After(now.Add(time.Minute)) {
			return l.cert, nil
		}
		// Rotation: keep the current key as previous for the grace window,
		// then issue a brand new key pair.
		if key, ok := l.cert.PrivateKey.(*ecdsa.PrivateKey); ok {
			c.clientPrev[agent] = prevClientKey{pub: &key.PublicKey, exp: now.Add(clientKeyGrace)}
		}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, tmpl, err := c.signClientCert(agent, &key.PublicKey, now)
		if err != nil {
			return nil, err
		}
		cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
		c.clients[agent] = &leaf{cert: cert, exp: tmpl.NotAfter}
		return cert, nil
	}

	// First mint: a brand new key pair.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, tmpl, err := c.signClientCert(agent, &key.PublicKey, now)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	c.clients[agent] = &leaf{cert: cert, exp: tmpl.NotAfter}
	return cert, nil
}

// signClientCert builds and signs the client certificate template for agent.
func (c *Cache) signClientCert(agent string, pub *ecdsa.PublicKey, now time.Time) ([]byte, *x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: agent, Organization: []string{"EgressGuard"}},
		DNSNames:     []string{agent},
		NotBefore:    now.Add(-leafBack),
		NotAfter:     now.Add(c.ttl),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.ca, pub, c.caKey)
	if err != nil {
		return nil, nil, err
	}
	return der, tmpl, nil
}

// ClientTTL is the lifetime of a minted client certificate. The proxy renews at
// half this interval.
func (c *Cache) ClientTTL() time.Duration { return c.ttl }

// AcceptClientKey reports whether pub is the current client key for agent, or
// the previous one within the rotation grace window. The proxy calls it after
// the chain and CN checks, so a rotated-out key stops authenticating quickly.
func (c *Cache) AcceptClientKey(agent string, pub *ecdsa.PublicKey) bool {
	if pub == nil || agent == "" {
		return false
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if l, ok := c.clients[agent]; ok {
		if key, ok := l.cert.PrivateKey.(*ecdsa.PrivateKey); ok && pub.Equal(&key.PublicKey) {
			return true
		}
	}
	if p, ok := c.clientPrev[agent]; ok && now.Before(p.exp) && p.pub.Equal(pub) {
		return true
	}
	return false
}

// PersistClientCert mints (or reuses) the client certificate for agent and
// publishes it under dir/<agent>/cert.pem (0644) and dir/<agent>/key.pem
// (0640). Each agent gets its own sub-directory so a deployment that mounts a
// single sub-directory per sandbox cannot read another agent's key. The key is
// group-readable so a sandbox running as a different uid but sharing the
// proxy's group can read it, while it stays unreadable to every other uid (in
// particular the CA private key at 0600 is unaffected). When dir is empty the
// certificate is only cached in memory and no file is written, which is what
// in-process tests use.
func (c *Cache) PersistClientCert(dir, agent string) (certPath, keyPath string, err error) {
	return c.publishClientCert(dir, agent, false)
}

func (c *Cache) publishClientCert(dir, agent string, force bool) (certPath, keyPath string, err error) {
	cert, err := c.clientCert(agent, force)
	if err != nil {
		return "", "", err
	}
	if dir == "" {
		return "", "", nil
	}
	sub := filepath.Join(dir, safeName(agent))
	if err := os.MkdirAll(sub, 0o750); err != nil {
		return "", "", err
	}
	// Explicit chmod so the sandbox (supplementary group 65532) can traverse the
	// per-agent sub-directory regardless of the process umask. 0750 gives the
	// group r-x: the sandbox reads its own cert/key, and the CA private key at
	// 0600 is unaffected. The residual limit (any sandbox in group 65532 can
	// read every agent's sub-directory) is documented in THREAT_MODEL.md.
	if err := os.Chmod(sub, 0o750); err != nil {
		return "", "", err
	}
	certPath = filepath.Join(sub, "cert.pem")
	keyPath = filepath.Join(sub, "key.pem")
	clientPath := filepath.Join(sub, "client.pem")

	key, ok := cert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return "", "", errors.New("certcache: client key is not ECDSA")
	}
	keyDer, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return "", "", err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDer})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})

	// Certificate first, then key, each via a temp file + atomic rename so the
	// sandbox never sees a half-written file and never sees a key without its
	// certificate. The explicit chmod defeats a restrictive umask: 0640 would
	// otherwise become 0600 under umask 077 and the sandbox could not read it.
	if err := writeFileAtomic(certPath, certPEM, 0o644); err != nil {
		return "", "", err
	}
	if err := writeFileAtomic(keyPath, keyPEM, 0o640); err != nil {
		return "", "", err
	}
	// Combined cert+key in one PEM (certificate first), for tools that take a
	// single client-certificate file (e.g. pip --client-cert). Same 0640 and
	// atomic write as the separate key file.
	clientPEM := make([]byte, 0, len(certPEM)+len(keyPEM))
	clientPEM = append(clientPEM, certPEM...)
	clientPEM = append(clientPEM, keyPEM...)
	if err := writeFileAtomic(clientPath, clientPEM, 0o640); err != nil {
		return "", "", err
	}
	// Publish the public CA next to the agent's key so a sandbox that mounts
	// only its own per-agent volume can still verify the proxy. The CA private
	// key is never written here (it stays in the proxy-only ca_file directory).
	if len(c.caPEM) > 0 {
		caPath := filepath.Join(sub, "ca.pem")
		if err := writeFileAtomic(caPath, c.caPEM, 0o644); err != nil {
			return "", "", err
		}
	}
	return certPath, keyPath, nil
}

// writeFileAtomic writes data to path via a temp file in the same directory and
// an atomic rename, then applies perm explicitly so the result is independent of
// the process umask.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".egressguard-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, perm); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// StartRenewer starts a background loop that force-renews and republishes every
// agent's client certificate every interval (call it with ttl/2). It returns a
// stop function. A non-positive interval or nil agents disables the loop and
// returns a no-op stop.
func (c *Cache) StartRenewer(dir string, interval time.Duration, agents func() []string, onError func(error)) func() {
	if interval <= 0 || agents == nil {
		return func() {}
	}
	done := make(chan struct{})
	var once sync.Once
	stop := func() { once.Do(func() { close(done) }) }
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-t.C:
				for _, a := range agents() {
					if _, _, err := c.publishClientCert(dir, a, true); err != nil && onError != nil {
						onError(err)
					}
				}
			}
		}
	}()
	return stop
}

// safeName maps an agent name to a filesystem-safe base name so a hostile or
// unusual agent name can never escape dir or collide with the CA files.
func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9',
			r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	// "." and ".." (or dot-only) must never become a path segment.
	if out == "" || strings.Trim(out, ".") == "" {
		return "_"
	}
	return out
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
			var victim string
			var victimExp time.Time
			first := true
			for h, l := range c.leaves {
				if first || l.exp.Before(victimExp) {
					victim = h
					victimExp = l.exp
					first = false
				}
			}
			delete(c.leaves, victim)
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
