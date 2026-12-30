// Package config loads and validates the single JSON policy document.
//
// JSON (not YAML) is used in Phase 1 so the tree has zero external module
// dependencies and builds offline; the YAML parser (gopkg.in/yaml.v3) lands in
// Phase 2 together with file watching. JSON stays supported as the canonical,
// machine-generatable format.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"github.com/egressguard/egressguard/internal/audit"
	"github.com/egressguard/egressguard/internal/broker"
	"github.com/egressguard/egressguard/internal/policy"
)

// Bounds enforced by Load/Validate. A config document is small by nature
// (a few agents and rules): anything past MaxConfigBytes is treated as a
// mistake or an attack, never parsed.
const (
	MaxConfigBytes            = 4 << 20 // 4 MiB hard cap on the file read by Load
	MaxBodyBytesLimit         = 64 << 20
	MaxUpstreamTimeoutSeconds = 600
	MinAdminTokenLen          = 16
)

type Config struct {
	ListenAddr             string `json:"listen_addr"`
	AdminAddr              string `json:"admin_addr"`
	AdminToken             string `json:"admin_token"`
	AdminReadToken         string `json:"admin_read_token"`
	AdminWriteToken        string `json:"admin_write_token"`
	InsecureAllowOpenAdmin bool   `json:"-"`
	// AdminTLSCert/AdminTLSKey are env-only (EGRESS_ADMIN_TLS_CERT/KEY, wired
	// by main): a cert path committed in the document would be the same
	// forgotten-in-prod mistake as the other escape hatches.
	AdminTLSCert               string             `json:"-"`
	AdminTLSKey                string             `json:"-"`
	CAFile                     string             `json:"ca_file"`
	AllowedConnectPorts        []int              `json:"allowed_connect_ports"`
	MaxBodyBytes               int64              `json:"max_body_bytes"`
	UpstreamTimeoutSeconds     int                `json:"upstream_timeout_seconds"`
	AllowPrivateNetworks       bool               `json:"allow_private_networks"`
	UpstreamInsecureSkipVerify bool               `json:"upstream_insecure_skip_verify"`
	MTLS                       MTLSConfig         `json:"mtls"`
	Audit                      AuditConfig        `json:"audit"`
	Broker                     BrokerConfig       `json:"broker"`
	Detect                     audit.DetectConfig `json:"detect"`
	Policy                     policy.Set         `json:"policy"`
}

// MTLSConfig turns on mutual TLS between the proxy and the sandboxes. When
// Required is true the proxy mints a short-lived client certificate per agent
// at boot (signed by the internal CA) and rejects any CONNECT whose TLS client
// certificate is missing, does not chain to the internal CA, or whose
// CommonName does not match the token-resolved agent. This is the real fix for
// the spoofable X-EgressGuard-Agent token: a stolen token is useless without
// the private key that never leaves the sandbox volume.
type MTLSConfig struct {
	Required              bool   `json:"required"`
	InsecureAllowDisabled bool   `json:"-"`
	ClientDir             string `json:"client_dir"`
}

// AuditConfig controls the optional append-only JSONL audit log. When
// PersistFile is empty, persistence is disabled (in-memory only, the default).
// Persisted lines go through the same masking as the in-memory audit: the query
// is hashed, never a secret or a placeholder.
type AuditConfig struct {
	PersistFile     string `json:"persist_file"`
	PersistMaxBytes int64  `json:"persist_max_bytes"`
	PersistMaxFiles int    `json:"persist_max_files"`
	PersistAllow    bool   `json:"persist_allow"`
}

// BrokerConfig holds the credential brokering settings. Secrets live in the
// encrypted vault, never in this document.
type BrokerConfig struct {
	Enabled       bool             `json:"enabled"`
	MasterKeyFile string           `json:"master_key_file"`
	VaultFile     string           `json:"vault_file"`
	Bindings      []broker.Binding `json:"bindings"`
}

// Default returns a safe baseline: loopback admin only, 443 only, 8 MiB bodies.
func Default() *Config {
	return &Config{
		ListenAddr:             ":8080",
		AdminAddr:              "127.0.0.1:9090",
		AllowedConnectPorts:    []int{443},
		MaxBodyBytes:           8 << 20,
		UpstreamTimeoutSeconds: 30,
	}
}

// Timeout is the per-request upstream budget.
func (c *Config) Timeout() time.Duration {
	if c.UpstreamTimeoutSeconds <= 0 {
		return 30 * time.Second
	}
	return time.Duration(c.UpstreamTimeoutSeconds) * time.Second
}

// Validate fails closed: a config that cannot be parsed or that would widen
// the egress surface is rejected at boot, never partially applied.
func (c *Config) Validate() error {
	if c.ListenAddr == "" {
		return fmt.Errorf("listen_addr is empty")
	}
	if c.AdminAddr == "" {
		return fmt.Errorf("admin_addr is empty")
	}
	if len(c.AllowedConnectPorts) == 0 {
		return fmt.Errorf("allowed_connect_ports is empty: refusing to start")
	}
	for _, p := range c.AllowedConnectPorts {
		if p <= 0 || p > 65535 {
			return fmt.Errorf("invalid allowed_connect_ports entry %d", p)
		}
	}
	if c.MaxBodyBytes <= 0 {
		return fmt.Errorf("max_body_bytes must be > 0")
	}
	if c.MaxBodyBytes > MaxBodyBytesLimit {
		return fmt.Errorf("max_body_bytes %d exceeds the %d-byte ceiling", c.MaxBodyBytes, int64(MaxBodyBytesLimit))
	}
	// <= 0 keeps the Timeout() fallback (30s); only absurd values are refused.
	if c.UpstreamTimeoutSeconds > MaxUpstreamTimeoutSeconds {
		return fmt.Errorf("upstream_timeout_seconds %d exceeds the %ds ceiling", c.UpstreamTimeoutSeconds, MaxUpstreamTimeoutSeconds)
	}
	// Empty admin tokens stay legal here (loopback-only posture is a
	// ValidateStartup concern); a *short* one is a false sense of security.
	for _, tok := range []struct {
		key string
		val string
	}{
		{"admin_token", c.AdminToken},
		{"admin_read_token", c.AdminReadToken},
		{"admin_write_token", c.AdminWriteToken},
	} {
		if tok.val != "" && len(tok.val) < MinAdminTokenLen {
			return fmt.Errorf("%s is %d characters: refusing a token shorter than %d characters", tok.key, len(tok.val), MinAdminTokenLen)
		}
	}
	// A security tool must not silently accept a non-loopback bind with
	// upstream verification disabled: that combination is a debugging aid and
	// has no legitimate production use.
	if c.UpstreamInsecureSkipVerify && !isLoopbackBind(c.ListenAddr) {
		return fmt.Errorf("upstream_insecure_skip_verify requires a loopback listen_addr, got %q", c.ListenAddr)
	}
	if err := c.Policy.Validate(); err != nil {
		return fmt.Errorf("policy: %w", err)
	}
	if c.Broker.Enabled {
		if c.Broker.MasterKeyFile == "" {
			return fmt.Errorf("broker: master_key_file is required when enabled")
		}
		if c.Broker.VaultFile == "" {
			return fmt.Errorf("broker: vault_file is required when enabled")
		}
		if len(c.Broker.Bindings) == 0 {
			return fmt.Errorf("broker: enabled with no bindings (fail-closed: nothing would work)")
		}
		if err := broker.ValidateBindings(c.Broker.Bindings); err != nil {
			return err
		}
	}
	return nil
}

// AdminTLSConfigured reports whether an admin TLS cert+key pair is wired
// (env EGRESS_ADMIN_TLS_CERT / EGRESS_ADMIN_TLS_KEY, loaded by main).
func (c *Config) AdminTLSConfigured() bool {
	return c.AdminTLSCert != "" && c.AdminTLSKey != ""
}

// ValidateStartup enforces the boot-time refusals that depend on the effective
// (post-override) listen/admin addresses. It is separate from Validate because
// the CLI can override admin_addr and ca_file after the file is loaded, so the
// file-level Validate cannot see the final values. Each refusal names the exact
// config key that re-enables the old behaviour.
func (c *Config) ValidateStartup() error {
	if !isLoopbackBind(c.AdminAddr) && !c.InsecureAllowOpenAdmin {
		switch {
		case !c.hasAdminToken():
			return fmt.Errorf("admin_token is empty and admin_addr %q is not loopback: set admin_token (or admin_read_token/admin_write_token), or set insecure_allow_open_admin: true to allow an open admin API", c.AdminAddr)
		case !c.AdminTLSConfigured():
			// A bearer token over plaintext HTTP is sniffable by anyone on
			// the path: off-loopback the admin API needs TLS *and* a token.
			return fmt.Errorf("admin_addr %q is not loopback and the admin API is served over plaintext HTTP: set EGRESS_ADMIN_TLS_CERT and EGRESS_ADMIN_TLS_KEY (admin TLS), or bind admin_addr to loopback, or set insecure_allow_open_admin: true", c.AdminAddr)
		}
	}
	if !c.MTLS.Required && !isLoopbackBind(c.ListenAddr) && !c.MTLS.InsecureAllowDisabled {
		return fmt.Errorf("mtls.required is false and listen_addr %q is not loopback: set mtls.required: true, or set mtls.insecure_allow_disabled: true to allow it", c.ListenAddr)
	}
	return nil
}

// hasAdminToken reports whether any admin bearer token is configured.
func (c *Config) hasAdminToken() bool {
	return c.AdminToken != "" || c.AdminReadToken != "" || c.AdminWriteToken != ""
}

// isLoopbackBind reports whether addr binds only the loopback interface.
// A wildcard host (":8080", "0.0.0.0:8080") is NOT loopback.
func isLoopbackBind(addr string) bool {
	host := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		host = h
	}
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Load reads, parses and validates the document. Decoding is strict
// (DisallowUnknownFields): a misspelled or obsolete key is an explicit error
// naming the key, never a silently ignored no-op. The read is bounded to
// MaxConfigBytes.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxConfigBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxConfigBytes {
		return nil, fmt.Errorf("parse %s: config file exceeds %d bytes", path, MaxConfigBytes)
	}
	cfg := Default()
	// The insecure escape hatches are env-only: a boolean committed in the
	// config file is the same forgotten-in-prod mistake, so refuse it here.
	var probe map[string]json.RawMessage
	if err := json.Unmarshal(raw, &probe); err == nil {
		if _, ok := probe["insecure_allow_open_admin"]; ok {
			return nil, fmt.Errorf("%s: insecure_allow_open_admin must be set via env EGRESS_INSECURE_ALLOW_OPEN_ADMIN, not in the config file", path)
		}
		if _, ok := probe["admin_tls_cert"]; ok {
			return nil, fmt.Errorf("%s: admin_tls_cert must be set via env EGRESS_ADMIN_TLS_CERT, not in the config file", path)
		}
		if _, ok := probe["admin_tls_key"]; ok {
			return nil, fmt.Errorf("%s: admin_tls_key must be set via env EGRESS_ADMIN_TLS_KEY, not in the config file", path)
		}
		if mraw, ok := probe["mtls"]; ok {
			var m map[string]json.RawMessage
			if json.Unmarshal(mraw, &m) == nil {
				if _, ok := m["insecure_allow_disabled"]; ok {
					return nil, fmt.Errorf("%s: mtls.insecure_allow_disabled must be set via env EGRESS_MTLS_INSECURE_ALLOW_DISABLED, not in the config file", path)
				}
			}
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	// A second JSON document trailing the first is a mistake, not a config.
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("parse %s: trailing data after the config document", path)
		}
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid %s: %w", path, err)
	}
	return cfg, nil
}
