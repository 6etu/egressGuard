package config

import (
	"strings"
	"testing"
)

func TestValidateStartupAdminOpenRefused(t *testing.T) {
	c := &Config{AdminAddr: "0.0.0.0:9090", ListenAddr: "127.0.0.1:0"}
	err := c.ValidateStartup()
	if err == nil || !strings.Contains(err.Error(), "insecure_allow_open_admin") {
		t.Fatalf("err = %v, want a message naming insecure_allow_open_admin", err)
	}
}

func TestValidateStartupAdminOpenAllowedByHatch(t *testing.T) {
	c := &Config{AdminAddr: "0.0.0.0:9090", ListenAddr: "127.0.0.1:0", InsecureAllowOpenAdmin: true}
	if err := c.ValidateStartup(); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestValidateStartupAdminLoopbackAccepted(t *testing.T) {
	c := &Config{AdminAddr: "127.0.0.1:9090", ListenAddr: "127.0.0.1:0"}
	if err := c.ValidateStartup(); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestValidateStartupMTLSDisabledRefused(t *testing.T) {
	c := &Config{AdminAddr: "127.0.0.1:9090", ListenAddr: "0.0.0.0:8080"}
	err := c.ValidateStartup()
	if err == nil || !strings.Contains(err.Error(), "mtls.insecure_allow_disabled") {
		t.Fatalf("err = %v, want a message naming mtls.insecure_allow_disabled", err)
	}
}

func TestValidateStartupMTLSDisabledAllowedByHatch(t *testing.T) {
	c := &Config{AdminAddr: "127.0.0.1:9090", ListenAddr: "0.0.0.0:8080", MTLS: MTLSConfig{InsecureAllowDisabled: true}}
	if err := c.ValidateStartup(); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestValidateStartupMTLSDisabledLoopbackAccepted(t *testing.T) {
	c := &Config{AdminAddr: "127.0.0.1:9090", ListenAddr: "127.0.0.1:0"}
	if err := c.ValidateStartup(); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}

func TestValidateStartupMTLSRequiredNonLoopbackAccepted(t *testing.T) {
	c := &Config{AdminAddr: "127.0.0.1:9090", ListenAddr: "172.30.98.10:8080", MTLS: MTLSConfig{Required: true}}
	if err := c.ValidateStartup(); err != nil {
		t.Fatalf("err = %v, want nil", err)
	}
}
