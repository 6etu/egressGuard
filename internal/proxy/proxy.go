// Package proxy is the egress enforcement point: CONNECT + MITM, deny-by-default
// policy, and structured audit. The order is always policy -> forward; nothing
// is forwarded before the policy verdict is known (D2, D5).
package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/egressguard/egressguard/internal/audit"
	"github.com/egressguard/egressguard/internal/broker"
	"github.com/egressguard/egressguard/internal/certcache"
	"github.com/egressguard/egressguard/internal/config"
	"github.com/egressguard/egressguard/internal/policy"
)

// agentHeader carries the write-only sandbox token. It is stripped before the
// request is forwarded upstream so the token never leaves the proxy.
const agentHeader = "X-EgressGuard-Agent"

// tunnelIdleTimeout bounds the wait for the next request on an established
// CONNECT tunnel. Without it a client that completes the handshake and then
// sends nothing pins a goroutine for the lifetime of the process.
const tunnelIdleTimeout = 120 * time.Second

// bufferedConn reads through the bufio.Reader returned by Hijack, so bytes
// that were already buffered before the handoff are not lost. A client may
// pipeline its TLS ClientHello behind the CONNECT request; reading the raw
// socket instead would wait forever for bytes sitting in the buffer.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

type Proxy struct {
	cfg       *config.Config
	pol       atomic.Pointer[policy.Set]
	certs     *certcache.Cache
	log       *audit.Logger
	transport *http.Transport
	m         *Metrics
	broker    *broker.Broker
	renewStop func()

	// strictAuditBaseline is the PersistenceFailures() value captured when
	// strict mode was activated in New. The tunnel guard trips when the
	// counter has moved past this baseline — i.e. at least one persisted
	// write failed SINCE strict mode went live. Capturing it at activation
	// (not per tunnel) means a tunnel opened after the breakage is refused
	// too, instead of blessing the degraded state as its own baseline.
	// Meaningful only when strictAudit is true.
	strictAudit         bool
	strictAuditBaseline int64
}

// Close stops background workers (the mTLS client-certificate renewer). It is
// safe to call once and safe to call when mTLS is disabled.
func (p *Proxy) Close() {
	if p.renewStop != nil {
		p.renewStop()
		p.renewStop = nil
	}
}

// SetBroker enables credential brokering. A nil broker disables it.
func (p *Proxy) SetBroker(b *broker.Broker) { p.broker = b }

var (
	errBodyTooLarge = errors.New("request body exceeds max_body_bytes")
	errEchoDetected = errors.New("upstream response echoed a secret or placeholder")
)

// handlerErr renders a transport/provider error for the audit log without
// ever embedding the request URL: url.Error values carry the substituted
// query string, which may contain a real secret. Only a fixed label plus the
// error type is recorded, never the message.
func handlerErr(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return "upstream error (" + ue.Op + ")"
	}
	return "request failed"
}

// New builds a proxy. It fails (returns error) rather than starting with a
// half-applied configuration.
func New(cfg *config.Config, logw io.Writer) (*Proxy, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	cc, err := certcache.New(cfg.CAFile, 512, 24*time.Hour)
	if err != nil {
		return nil, fmt.Errorf("certcache: %w", err)
	}
	p := &Proxy{
		cfg:   cfg,
		certs: cc,
		log:   audit.New(logw),
		m:     &Metrics{},
	}
	p.pol.Store(&cfg.Policy)
	p.log.SetDetection(cfg.Detect)
	p.log.OnAlert = func(a audit.Alert) { p.m.Alerts.Add(1) }
	// Optional append-only JSONL audit log. A failure to open it fails closed at
	// boot rather than silently running without the persisted record.
	if cfg.Audit.PersistFile != "" {
		if err := p.log.EnablePersistence(cfg.Audit.PersistFile, cfg.Audit.PersistMaxBytes, cfg.Audit.PersistMaxFiles, cfg.Audit.PersistAllow); err != nil {
			return nil, fmt.Errorf("audit persist: %w", err)
		}
		// Strict audit (P1-13 wiring): persistence is configured, so audit
		// failures must fail closed. There is no config knob for this (and
		// this lot may not touch internal/config), so strict mode activates
		// exactly when a PersistFile is set — the safe default: whoever
		// asked for a durable audit trail asked for audit-or-die semantics.
		// The baseline is captured NOW, before any request is served, so the
		// tunnel guard trips on the first failure observed after boot.
		p.log.SetStrictPersistence(true)
		p.strictAudit = true
		p.strictAuditBaseline = p.log.PersistenceFailures()
	}
	// Mutual TLS: mint and publish a client certificate for every agent so the
	// sandbox can present it on CONNECT. Fail-closed at boot: if a client cert
	// cannot be minted or written, the proxy refuses to start rather than
	// silently running without the mTLS boundary.
	if cfg.MTLS.Required {
		dir := clientDir(cfg)
		for _, a := range cfg.Policy.Agents {
			if _, _, err := cc.PersistClientCert(dir, a.Name); err != nil {
				return nil, fmt.Errorf("mtls: client cert for agent %q: %w", a.Name, err)
			}
		}
		// Renew client certificates at half their lifetime so the files on disk
		// never expire under a long-lived sandbox. The agent set is re-read from
		// the live policy on every tick, so agents added by a reload are covered.
		p.renewStop = cc.StartRenewer(dir, cc.ClientTTL()/2, func() []string {
			set := p.pol.Load()
			out := make([]string, 0, len(set.Agents))
			for _, a := range set.Agents {
				out = append(out, a.Name)
			}
			return out
		}, func(err error) {
			p.m.FailClosed.Add(1)
			p.m.Inc("", "fail_closed")
			p.log.Log(audit.Entry{Verdict: "fail_closed", Err: "mtls: renew client cert"})
		})
	}
	p.transport = &http.Transport{
		DialContext: p.dialContext,
		// The proxy always speaks HTTP/1.1 to the sandbox. An HTTP/2
		// upstream response cannot be re-framed by Response.Write for an
		// HTTP/1.1 client: it carries no Content-Length and its status line
		// is "HTTP/2.0", so the client waits for a connection close that
		// keep-alive never sends. Keep upstream on HTTP/1.1 and normalise
		// the response before writing it (see handleConnect).
		ForceAttemptHTTP2:     false,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{},
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.UpstreamInsecureSkipVerify},
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   8,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: cfg.Timeout(),
	}
	return p, nil
}

// SetDetection updates the heuristic thresholds (used on config reload).
func (p *Proxy) SetDetection(c audit.DetectConfig) { p.log.SetDetection(c) }

// SetPolicy swaps the policy atomically. A nil set is ignored (fail-closed).
func (p *Proxy) SetPolicy(s *policy.Set) {
	if s == nil {
		return
	}
	p.pol.Store(s)
	// A reload may introduce new agents: publish their client certificates so
	// mTLS keeps working without a restart. A failure here is logged, not fatal:
	// the already-running agents keep their existing certs, and a new agent that
	// cannot get a cert simply cannot connect (fail-closed at CONNECT).
	if p.cfg.MTLS.Required {
		dir := clientDir(p.cfg)
		for _, a := range s.Agents {
			if _, _, err := p.certs.PersistClientCert(dir, a.Name); err != nil {
				p.m.Inc(a.Name, "fail_closed")
				p.log.Log(audit.Entry{Verdict: "fail_closed",
					Err: "mtls: persist client cert for agent " + a.Name})
			}
		}
	}
}

// caDir returns the directory that holds ca_file (where the CA key lives), or
// "" when no CA file is configured (in-memory only).
func caDir(caFile string) string {
	if caFile == "" {
		return ""
	}
	return filepath.Dir(caFile)
}

// clientDir is where per-agent client certificates are published. It defaults
// to the CA directory for backward compatibility, or mtls.client_dir when set
// (the Compose demo uses one named volume per agent under this directory).
func clientDir(cfg *config.Config) string {
	if cfg.MTLS.ClientDir != "" {
		return cfg.MTLS.ClientDir
	}
	return caDir(cfg.CAFile)
}

// Metrics exposes the counters for the admin handler.
func (p *Proxy) Metrics() *Metrics { return p.m }

// CAPool returns the internal trust root to install in the sandbox
// (ca-certificates), so the sandbox trusts only the MITM CA.
func (p *Proxy) CAPool() *x509.CertPool { return p.certs.CAPool() }

// Recent returns the in-memory request ring for the dashboard.
func (p *Proxy) Recent() []audit.Entry { return p.log.Recent() }

// Alerts returns the in-memory alert ring for the dashboard.
func (p *Proxy) Alerts() []audit.Alert { return p.log.Alerts() }

// Agents returns the active agent names and rules (tokens excluded).
func (p *Proxy) Agents() []policy.Agent {
	set := p.pol.Load()
	out := make([]policy.Agent, 0, len(set.Agents))
	for _, a := range set.Agents {
		out = append(out, policy.Agent{Name: a.Name, Rules: a.Rules})
	}
	return out
}

// PolicySnapshot renders the active policy without tokens, for the admin API.
func (p *Proxy) PolicySnapshot() any {
	type pubAgent struct {
		Name  string        `json:"name"`
		Rules []policy.Rule `json:"rules"`
	}
	set := p.pol.Load()
	out := struct {
		Agents []pubAgent `json:"agents"`
	}{}
	for _, a := range set.Agents {
		out.Agents = append(out.Agents, pubAgent{Name: a.Name, Rules: a.Rules})
	}
	return out
}

func (p *Proxy) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return dialPinned(ctx, network, addr, p.cfg.AllowPrivateNetworks)
}

func (p *Proxy) portAllowed(port int) bool {
	for _, a := range p.cfg.AllowedConnectPorts {
		if a == port {
			return true
		}
	}
	return false
}

// ServeHTTP is the entry point for both CONNECT and (refused) clear-text.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleConnect(w, r)
		return
	}
	// Amendment (4): clear-text absolute-form HTTP is refused outright. A
	// clear-text request cannot carry the placeholder safely and cannot be
	// authenticated, so there is no safe policy to apply.
	p.m.Requests.Add(1)
	p.m.Denied.Add(1)
	clearAgent := r.Header.Get(agentHeader)
	p.m.Inc(clearAgent, "deny_cleartext")
	p.log.Log(audit.Entry{
		Agent:       clearAgent,
		Method:      r.Method,
		Host:        r.Host,
		Path:        r.URL.Path,
		QuerySHA256: querySHA256(r.URL.RawQuery),
		Verdict:     "deny_cleartext",
		Err:         "cleartext HTTP refused; use HTTPS via CONNECT",
	})
	http.Error(w, "cleartext HTTP is not permitted; use HTTPS through CONNECT", http.StatusBadRequest)
}

func (p *Proxy) handleConnect(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	// Refuse authority forms that hide the real destination (userinfo,
	// absolute-URI) explicitly instead of relying on parser quirks.
	if strings.Contains(r.Host, "@") || strings.Contains(r.Host, "://") {
		p.m.Requests.Add(1)
		p.m.Denied.Add(1)
		p.m.Inc("", "deny_no_rule")
		p.log.Log(audit.Entry{Host: r.Host, Verdict: "deny_no_rule", Err: "CONNECT authority must be a bare host:port", DurationMS: time.Since(start).Milliseconds()})
		http.Error(w, "invalid CONNECT authority", http.StatusBadRequest)
		return
	}
	host, port := splitHostPort(r.Host, 443)
	agentName := ""

	set := p.pol.Load()
	agent, ok := set.AgentByToken(r.Header.Get(agentHeader))
	if !ok {
		p.denyConnect(w, r, host, port, "", http.StatusForbidden, "deny_unknown_agent", "unknown or missing agent token", start)
		return
	}
	agentName = agent.Name

	if !p.portAllowed(port) {
		p.denyConnect(w, r, host, port, agentName, http.StatusForbidden, "deny_port",
			fmt.Sprintf("CONNECT to port %d is not allowed", port), start)
		return
	}
	rule, ok := set.Match(agent, host, port, http.MethodConnect)
	if !ok {
		p.denyConnect(w, r, host, port, agentName, http.StatusForbidden, "deny_no_rule",
			"no allow rule matches this destination", start)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		p.denyConnect(w, r, host, port, agentName, http.StatusInternalServerError, "fail_closed",
			"hijacking unsupported", start)
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		p.m.FailClosed.Add(1)
		p.m.Inc(agentName, "fail_closed")
		return
	}
	// Close through the TLS layer once it exists: closing the raw TCP conn
	// skips close_notify, and TLS clients report "unexpected eof" (curl 56)
	// even when the HTTP response was complete. This is not cosmetic: an
	// upstream "Connection: close" makes the proxy return right after the
	// response, which is exactly when the truncation is visible.
	var tconn *tls.Conn
	defer func() {
		if tconn != nil {
			_ = tconn.Close()
			return
		}
		_ = conn.Close()
	}()

	if _, err := brw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		p.m.FailClosed.Add(1)
		p.m.Inc(agentName, "fail_closed")
		return
	}
	if err := brw.Flush(); err != nil {
		p.m.FailClosed.Add(1)
		p.m.Inc(agentName, "fail_closed")
		return
	}

	tlsCfg, err := p.certs.ServerConfigFor(host, p.cfg.MTLS.Required)
	if err != nil {
		p.m.FailClosed.Add(1)
		p.m.Inc(agentName, "fail_closed")
		p.log.Log(audit.Entry{Agent: agentName, Host: host, Port: port, Verdict: "fail_closed",
			Err: "leaf certificate generation failed", DurationMS: time.Since(start).Milliseconds()})
		return
	}
	if p.cfg.MTLS.Required {
		// Bind the authenticated client certificate to the agent resolved from
		// the token: a valid cert for a different agent must not open this
		// tunnel. RequireAndVerifyClientCert already proved the chain and the
		// clientAuth EKU; this proves the identity.
		want := agent.Name
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("mtls: client presented no certificate")
			}
			leaf := cs.PeerCertificates[0]
			// CN and SAN must both designate exactly the same agent: no
			// prefix, no empty string, no wildcard. Exact comparison only.
			if got := leaf.Subject.CommonName; got == "" || got != want {
				return fmt.Errorf("mtls: client certificate CN %q does not exactly match agent %q", got, want)
			}
			if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != want {
				return fmt.Errorf("mtls: client certificate SAN %v does not exactly match agent %q", leaf.DNSNames, want)
			}
			// The chain and identity prove the agent; the key check proves the
			// certificate is still current (a rotated-out key stops working
			// after the grace window, even though the CA would still trust it).
			pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
			if !ok || !p.certs.AcceptClientKey(want, pub) {
				return fmt.Errorf("mtls: client key for agent %q is not current (rotated or unknown)", want)
			}
			return nil
		}
	}
	tconn = tls.Server(&bufferedConn{Conn: conn, r: brw.Reader}, tlsCfg)
	// The sandbox side is untrusted: bound the handshake so a client that
	// connects and then stalls cannot pin a goroutine for the process
	// lifetime (a slowloris on the tunnel, not just on the listener).
	_ = conn.SetDeadline(time.Now().Add(p.cfg.Timeout()))
	if err := tconn.HandshakeContext(context.Background()); err != nil {
		p.m.FailClosed.Add(1)
		p.m.Inc(agentName, "fail_closed")
		reason := "TLS handshake with sandbox failed"
		if p.cfg.MTLS.Required {
			reason = "mTLS handshake with sandbox failed"
		}
		p.log.Log(audit.Entry{Agent: agentName, Host: host, Port: port, Verdict: "fail_closed",
			Err: reason, DurationMS: time.Since(start).Milliseconds()})
		return
	}
	_ = conn.SetDeadline(time.Time{})

	br := bufio.NewReader(io.LimitReader(tconn, 1<<20)) // bound request head (slowloris)
	for {
		// Bound the wait for the next request. ReadRequest only reads the
		// head; the body gets its own deadline below.
		_ = tconn.SetReadDeadline(time.Now().Add(tunnelIdleTimeout))
		req, err := http.ReadRequest(br)
		_ = tconn.SetReadDeadline(time.Time{})
		if err != nil {
			// A clean EOF is the client finishing with the tunnel: silent.
			// Anything else is a malformed request and must leave a trace,
			// otherwise a rejected tunnel looks like a healthy idle close.
			if !errors.Is(err, io.EOF) {
				p.m.FailClosed.Add(1)
				p.m.Inc(agentName, "fail_closed")
				p.log.Log(audit.Entry{Agent: agentName, Host: host, Port: port, Verdict: "fail_closed",
					Err: "malformed request on tunnel", DurationMS: time.Since(start).Milliseconds()})
			}
			return
		}
		reqStart := time.Now()
		// A CONNECT inside an established tunnel is never an application
		// method: refuse it outright instead of exempting it from Match.
		if req.Method == http.MethodConnect || req.Method == http.MethodTrace {
			p.m.Requests.Add(1)
			p.m.Denied.Add(1)
			p.m.Inc(agentName, "deny_no_rule")
			p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: host, Port: port, Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "deny_no_rule", Err: "CONNECT/TRACE inside a tunnel is not an application method", DurationMS: time.Since(reqStart).Milliseconds()})
			writeRaw(tconn, http.StatusForbidden, "forbidden: method not allowed inside tunnel")
			return
		}
		// Absolute-form or userinfo inside the tunnel must not smuggle a
		// different authority past the Host check below.
		if req.URL.Scheme != "" || req.URL.Host != "" || req.URL.Opaque != "" || strings.Contains(req.Host, "@") {
			p.m.Requests.Add(1)
			p.m.Denied.Add(1)
			p.m.Inc(agentName, "deny_host_mismatch")
			p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: host, Port: port, Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "deny_host_mismatch", Err: "absolute-form/userinfo request refused", DurationMS: time.Since(reqStart).Milliseconds()})
			writeRaw(tconn, http.StatusForbidden, "forbidden: malformed authority")
			return
		}
		reqHost, reqPort := splitHostPort(req.Host, port)
		if req.Host == "" {
			p.m.Requests.Add(1)
			p.m.Denied.Add(1)
			p.m.Inc(agentName, "deny_host_mismatch")
			p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: host, Port: port, Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "deny_host_mismatch", Err: "missing Host header on tunneled request", DurationMS: time.Since(reqStart).Milliseconds()})
			writeRaw(tconn, http.StatusForbidden, "forbidden: missing Host header")
			return
		}
		// The port dialled must be the port that was verified: refuse any
		// internal port that differs from the CONNECT port.
		if reqPort != port {
			p.m.Requests.Add(1)
			p.m.Denied.Add(1)
			p.m.Inc(agentName, "deny_host_mismatch")
			p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: reqHost, Port: reqPort, Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "deny_host_mismatch", Err: "internal port differs from CONNECT port", DurationMS: time.Since(reqStart).Milliseconds()})
			writeRaw(tconn, http.StatusForbidden, "forbidden: port differs from CONNECT")
			return
		}
		if !strings.EqualFold(reqHost, host) {
			p.m.Requests.Add(1)
			p.m.Denied.Add(1)
			p.m.Inc(agentName, "deny_host_mismatch")
			p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: reqHost, Port: reqPort,
				Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "deny_host_mismatch",
				Err: "request host differs from CONNECT host", DurationMS: time.Since(reqStart).Milliseconds()})
			writeRaw(tconn, http.StatusForbidden, "forbidden: host mismatch")
			return
		}

		// Re-evaluate per request on the *current* policy: re-resolve the
		// agent by name so a revoked or tightened agent loses access on the
		// very next request of an already-open tunnel.
		set = p.pol.Load()
		curAgent, ok := set.AgentByName(agentName)
		if !ok {
			p.m.Requests.Add(1)
			p.m.Denied.Add(1)
			p.m.Inc(agentName, "deny_unknown_agent")
			p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: reqHost, Port: reqPort, Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "deny_unknown_agent", Err: "agent no longer present in current policy", DurationMS: time.Since(reqStart).Milliseconds()})
			writeRaw(tconn, http.StatusForbidden, "forbidden: agent revoked")
			return
		}
		agent = curAgent
		rule, ok = set.Match(agent, reqHost, reqPort, req.Method)
		if !ok {
			p.m.Requests.Add(1)
			p.m.Denied.Add(1)
			p.m.Inc(agentName, "deny_no_rule")
			p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: reqHost, Port: reqPort,
				Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "deny_no_rule",
				Err: "no allow rule matches method/host", DurationMS: time.Since(reqStart).Milliseconds()})
			writeRaw(tconn, http.StatusForbidden, "forbidden: no matching egress rule")
			return
		}

		// Strict audit (P1-13 wiring): when persistence is configured, a
		// persisted-write failure since strict mode went live (see New for
		// the baseline) means the durable audit trail is broken — refuse
		// fail-closed BEFORE anything is forwarded, and close the tunnel.
		// Placed after every policy/validation verdict above (so allowed
		// requests are the last to be gated — denies are already refused)
		// and before brokering/body handling, so a broken audit file can
		// never be the reason a secret-bearing request slips through.
		if p.strictAudit && p.log.PersistenceFailures() > p.strictAuditBaseline {
			p.m.Requests.Add(1)
			p.m.FailClosed.Add(1)
			p.m.Inc(agentName, "fail_closed")
			p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: reqHost, Port: reqPort,
				Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "fail_closed",
				Err: "audit persistence failed", DurationMS: time.Since(reqStart).Milliseconds()})
			writeRaw(tconn, http.StatusForbidden, "forbidden: audit persistence failed")
			return
		}

		// Credential brokering: the body is buffered only when the broker is
		// active, so a placeholder can be substituted (or the request denied)
		// before anything leaves the proxy.
		var (
			reqBytes []byte
			outcome  broker.Outcome
			rawQuery = req.URL.RawQuery
		)
		if p.broker != nil {
			_ = tconn.SetReadDeadline(time.Now().Add(p.cfg.Timeout()))
			reqBytes, err = readBody(req.Body, p.cfg.MaxBodyBytes)
			_ = tconn.SetReadDeadline(time.Time{})
			if err != nil {
				p.m.Requests.Add(1)
				p.m.FailClosed.Add(1)
				p.m.Inc(agentName, "fail_closed")
				p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: reqHost, Port: reqPort,
					Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "fail_closed", Err: handlerErr(err)})
				writeRaw(tconn, http.StatusBadGateway, "bad gateway")
				return
			}
			bctx, bcancel := context.WithTimeout(context.Background(), p.cfg.Timeout())
			outcome, rawQuery, reqBytes, err = p.broker.Apply(bctx, agentName, req.Method,
				reqHost, req.URL.Path, rawQuery, req.Header, reqBytes)
			bcancel()
			if err != nil {
				p.m.Requests.Add(1)
				p.m.FailClosed.Add(1)
				p.m.Inc(agentName, "fail_closed")
				p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: reqHost, Port: reqPort,
					Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "fail_closed", Err: handlerErr(err)})
				writeRaw(tconn, http.StatusBadGateway, "bad gateway")
				return
			}
			if outcome.Denied {
				p.m.Requests.Add(1)
				p.m.Denied.Add(1)
				p.m.Inc(agentName, "deny_placeholder")
				p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: reqHost, Port: reqPort,
					Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "deny_placeholder", Binding: outcome.BindingID,
					Placeholder: true, Err: outcome.Reason})
				writeRaw(tconn, http.StatusForbidden,
					"forbidden: credential placeholder is not allowed for this destination")
				return
			}
		} else {
			_ = tconn.SetReadDeadline(time.Now().Add(p.cfg.Timeout()))
			reqBytes, err = readBody(req.Body, p.cfg.MaxBodyBytes)
			_ = tconn.SetReadDeadline(time.Time{})
			if err != nil {
				p.m.Requests.Add(1)
				p.m.FailClosed.Add(1)
				p.m.Inc(agentName, "fail_closed")
				p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: reqHost, Port: reqPort,
					Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "fail_closed", Err: handlerErr(err)})
				writeRaw(tconn, http.StatusBadGateway, "bad gateway")
				return
			}
		}

		// Dial exactly the host:port that policy just verified, never the
		// raw Host header (which may omit the port or smuggle userinfo).
		target := "https://" + net.JoinHostPort(reqHost, strconv.Itoa(reqPort)) + req.URL.Path
		if rawQuery != "" {
			target += "?" + rawQuery
		}
		var body *audit.CountingBody
		body = audit.NewCountingBody(io.NopCloser(bytes.NewReader(reqBytes)), p.cfg.MaxBodyBytes)
		// Bound the whole upstream exchange. ResponseHeaderTimeout only
		// covers the wait for headers; a body that stalls mid-stream would
		// otherwise hold the tunnel open forever.
		ctx, cancel := context.WithTimeout(context.Background(), p.cfg.Timeout())
		out, err := http.NewRequestWithContext(ctx, req.Method, target, body)
		if err != nil {
			cancel()
			p.m.Requests.Add(1)
			p.m.FailClosed.Add(1)
			p.m.Inc(agentName, "fail_closed")
			p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: reqHost, Port: reqPort,
				Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), Verdict: "fail_closed", Err: handlerErr(err)})
			writeRaw(tconn, http.StatusBadGateway, "bad gateway")
			return
		}
		copyHeaders(out.Header, req.Header)
		out.Host = req.Host
		// Substitution can change the body length: always advertise the real one.
		if p.broker != nil {
			out.ContentLength = int64(len(reqBytes))
		} else {
			out.ContentLength = req.ContentLength
		}

		resp, err := p.transport.RoundTrip(out)
		if err != nil {
			cancel()
			p.m.Requests.Add(1)
			p.m.FailClosed.Add(1)
			p.m.Inc(agentName, "fail_closed")
			p.log.Log(audit.Entry{Agent: agentName, Method: req.Method, Host: reqHost, Port: reqPort,
				Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), ReqBytes: body.N, ReqSHA256: body.Sum(),
				Verdict: "fail_closed", Err: handlerErr(err), DurationMS: time.Since(reqStart).Milliseconds()})
			writeRaw(tconn, http.StatusBadGateway, "bad gateway")
			return
		}
		resp.Body = audit.NewCountingBody(resp.Body, 0)
		rbody := resp.Body.(*audit.CountingBody)
		// The sandbox side is always HTTP/1.1. Never leak the upstream
		// protocol version: an "HTTP/2.0" status line with no framing makes
		// an HTTP/1.1 client wait for a close that keep-alive never sends.
		resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1

		// Echo protection: on a host that has a binding, buffer the whole
		// response and scan it for the substituted secret or the placeholder
		// BEFORE any byte reaches the sandbox. Headers/trailers and body are
		// all scanned. Nothing is streamed until the scan completes: a
		// streamed-then-cut response would already have leaked the secret.
		// This is not DLP (a re-encoded secret still passes); it closes the
		// plain echo case.
		if p.broker != nil && p.broker.HasBindingForHost(agentName, reqHost) {
			clean, serr := p.scanResponseBody(tconn, resp, agentName, reqHost, reqPort, req, reqStart, outcome.BindingID)
			if serr != nil {
				_ = resp.Body.Close()
				cancel()
				return
			}
			resp.Body = io.NopCloser(bytes.NewReader(clean))
			resp.ContentLength = int64(len(clean))
			resp.Trailer = nil
		}
		// The sandbox can be as slow as it wants reading the response; bound
		// the write so a client that stops reading cannot pin the goroutine.
		_ = tconn.SetWriteDeadline(time.Now().Add(p.cfg.Timeout()))
		writeErr := resp.Write(tconn)
		_ = tconn.SetWriteDeadline(time.Time{})
		_ = resp.Body.Close()
		cancel()

		p.m.Requests.Add(1)
		p.m.Allowed.Add(1)
		p.m.Inc(agentName, "allow")
		p.log.Log(audit.Entry{
			Agent: agentName, Method: req.Method, Host: reqHost, Port: reqPort,
			Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery), ReqBytes: body.N, RespBytes: rbody.N,
			Status: resp.StatusCode, Verdict: "allow", Rule: rule.String(),
			Binding: outcome.BindingID, Placeholder: outcome.Found,
			ReqSHA256: body.Sum(), DurationMS: time.Since(reqStart).Milliseconds(),
		})
		if writeErr != nil {
			return
		}
		if resp.Close {
			return
		}
	}
}

// scanResponseBody buffers and scans an upstream response for an echoed secret
// or placeholder. It returns the clean bytes on success; on any problem it logs
// fail_closed (host, binding, reason only — never the secret) and writes 502.
func (p *Proxy) scanResponseBody(tconn net.Conn, resp *http.Response, agent, host string, port int,
	req *http.Request, start time.Time, binding string) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(resp.Body, p.cfg.MaxBodyBytes+1))
	if err != nil || int64(len(body)) > p.cfg.MaxBodyBytes {
		p.failEcho(tconn, agent, host, port, req, start, binding, "response read failed or too large")
		return nil, errBodyTooLarge
	}
	scan := body
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Encoding")), "gzip") {
		gz, gerr := gzip.NewReader(bytes.NewReader(body))
		if gerr != nil {
			p.failEcho(tconn, agent, host, port, req, start, binding, "gzip decode failed")
			return nil, gerr
		}
		dec, derr := io.ReadAll(io.LimitReader(gz, p.cfg.MaxBodyBytes+1))
		_ = gz.Close()
		if derr != nil {
			p.failEcho(tconn, agent, host, port, req, start, binding, "gzip decode failed")
			return nil, derr
		}
		scan = dec
	}
	tokens, terr := func() ([]string, error) {
		rctx, rcancel := context.WithTimeout(context.Background(), p.cfg.Timeout())
		defer rcancel()
		return p.broker.ResponseTokens(rctx, agent, host)
	}()
	if terr != nil {
		p.failEcho(tconn, agent, host, port, req, start, binding, "secret resolve failed")
		return nil, terr
	}
	for _, tok := range tokens {
		if tok == "" {
			continue
		}
		if bytes.Contains(scan, []byte(tok)) || headerContainsToken(resp.Header, tok) || headerContainsToken(resp.Trailer, tok) {
			p.failEcho(tconn, agent, host, port, req, start, binding, "echo_detected")
			return nil, errEchoDetected
		}
	}
	return body, nil
}

func (p *Proxy) failEcho(tconn net.Conn, agent, host string, port int, req *http.Request,
	start time.Time, binding, reason string) {
	p.m.Requests.Add(1)
	p.m.FailClosed.Add(1)
	p.m.Inc(agent, "fail_closed")
	p.log.Log(audit.Entry{Agent: agent, Method: req.Method, Host: host, Port: port,
		Path: req.URL.Path, QuerySHA256: querySHA256(req.URL.RawQuery),
		Verdict: "fail_closed", Binding: binding, Err: reason, DurationMS: time.Since(start).Milliseconds()})
	writeRaw(tconn, http.StatusBadGateway, "bad gateway")
}

// querySHA256 hashes the raw query string so a secret passed as a URL
// parameter never reaches the audit log or the CSV export in cleartext.
// Returns "" when there is no query.
func querySHA256(raw string) string {
	if raw == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func (p *Proxy) denyConnect(w http.ResponseWriter, r *http.Request, host string, port int,
	agentName string, status int, verdict, reason string, start time.Time) {
	p.m.Requests.Add(1)
	p.m.Denied.Add(1)
	p.m.Inc(agentName, verdict)
	p.log.Log(audit.Entry{
		Agent: agentName, Host: host, Port: port, Verdict: verdict, Err: reason,
		DurationMS: time.Since(start).Milliseconds(),
	})
	http.Error(w, reason, status)
}

var hopByHop = map[string]bool{
	"connection":          true,
	"proxy-connection":    true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
}

func copyHeaders(dst, src http.Header) {
	// Headers named by Connection: are hop-by-hop for this request and must
	// not be forwarded either. X-Forwarded-* / Forwarded are stripped: the
	// proxy never asserts a client identity downstream.
	named := map[string]bool{}
	for _, v := range src.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok != "" {
				named[tok] = true
			}
		}
	}
	for k, vv := range src {
		lk := strings.ToLower(k)
		if hopByHop[lk] || named[lk] || lk == strings.ToLower(agentHeader) ||
			strings.HasPrefix(lk, "x-forwarded-") || lk == "forwarded" {
			continue
		}
		for _, v := range vv {
			dst.Add(k, v)
		}
	}
}

// headerContainsToken reports whether any header value contains tok.
func headerContainsToken(h http.Header, tok string) bool {
	if h == nil || tok == "" {
		return false
	}
	for _, vv := range h {
		for _, v := range vv {
			if strings.Contains(v, tok) {
				return true
			}
		}
	}
	return false
}

func splitHostPort(hostport string, defPort int) (string, int) {
	if hostport == "" {
		return "", defPort
	}
	h, p, err := net.SplitHostPort(hostport)
	if err != nil {
		h = strings.TrimSuffix(hostport, ".")
		return strings.ToLower(h), defPort
	}
	n, err := strconv.Atoi(p)
	if err != nil {
		return strings.ToLower(strings.TrimSuffix(h, ".")), -1
	}
	return strings.ToLower(strings.TrimSuffix(h, ".")), n
}

// readBody buffers at most max bytes; anything larger is a fail-closed error.
func readBody(r io.ReadCloser, max int64) ([]byte, error) {
	defer r.Close()
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, fmt.Errorf("read request body: %w", err)
	}
	if int64(len(b)) > max {
		return nil, errBodyTooLarge
	}
	return b, nil
}

func writeRaw(w io.Writer, status int, reason string) {
	body := reason + "\n"
	fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s",
		status, http.StatusText(status), len(body), body)
}
