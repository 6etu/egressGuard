package config

import (
	"strings"
	"testing"
)

func TestValidateAdminRoleTokenLengths(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(*Config)
	}{
		{"read", func(c *Config) { c.AdminReadToken = "short" }},
		{"write", func(c *Config) { c.AdminWriteToken = "short" }},
	} {
		c := validCfg()
		tc.set(c)
		err := c.Validate()
		if err == nil || !strings.Contains(err.Error(), "admin_"+tc.name+"_token") {
			t.Fatalf("%s: err = %v, want refusal naming admin_%s_token", tc.name, err, tc.name)
		}
	}
	c := validCfg()
	c.AdminReadToken = "0123456789abcdef"
	c.AdminWriteToken = "fedcba9876543210"
	if err := c.Validate(); err != nil {
		t.Fatalf("16-char role tokens: err = %v, want nil", err)
	}
}

func TestValidateStartupNonLoopbackRoleTokenAcceptedWithTLS(t *testing.T) {
	c := &Config{
		AdminAddr:      "0.0.0.0:9090",
		ListenAddr:     "127.0.0.1:0",
		AdminReadToken: "0123456789abcdef0123",
		AdminTLSCert:   "/tmp/admin.crt",
		AdminTLSKey:    "/tmp/admin.key",
	}
	if err := c.ValidateStartup(); err != nil {
		t.Fatalf("err = %v, want nil (role token + TLS)", err)
	}
	// A role token without TLS is still refused off-loopback.
	c.AdminTLSCert, c.AdminTLSKey = "", ""
	if err := c.ValidateStartup(); err == nil || !strings.Contains(err.Error(), "TLS") {
		t.Fatalf("err = %v, want refusal naming TLS", err)
	}
}

func TestReloadRefusesAdminRoleTokenChange(t *testing.T) {
	doc := strings.Replace(adminTokenDoc, `"admin_token": "0123456789abcdef0123",`,
		`"admin_read_token": "aaaaaaaaaaaaaaaaaaaa",`, 1)
	path := writeCfg(t, doc)
	boot, err := Load(path)
	if err != nil {
		t.Fatalf("Load boot: %v", err)
	}
	var applied []*Config
	rejects := 0
	rl := newTestReloader(t, path, &applied, &rejects)
	rl.SeedBaseline(boot)

	rewriteCfg(t, path, strings.Replace(doc, "aaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbb", 1))
	err = rl.Reload()
	if err == nil || !strings.Contains(err.Error(), "admin_read_token") {
		t.Fatalf("err = %v, want refusal naming admin_read_token", err)
	}
	if len(applied) != 0 || rejects != 1 {
		t.Fatalf("applied=%d rejects=%d, want 0/1", len(applied), rejects)
	}
}
