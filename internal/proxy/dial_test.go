package proxy

import (
	"net"
	"testing"
)

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "10.1.2.3", "172.16.5.5", "192.168.1.1",
		"169.254.169.254", "100.64.0.1", "0.0.0.0", "224.0.0.1",
		"::1", "fe80::1", "fc00::1", "::ffff:127.0.0.1",
		"64:ff9b:1::1", "2001:2::1", "2001:20::1", "64:ff9b::a00:1",
	}
	for _, s := range blocked {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("bad test IP %q", s)
		}
		if !isBlockedIP(ip) {
			t.Errorf("%s must be blocked", s)
		}
	}
	allowed := []string{"1.1.1.1", "8.8.8.8", "140.82.113.4", "20.250.119.72", "2606:4700::1111"}
	for _, s := range allowed {
		ip := net.ParseIP(s)
		if ip == nil {
			t.Fatalf("bad test IP %q", s)
		}
		if isBlockedIP(ip) {
			t.Errorf("%s must be allowed", s)
		}
	}
	if !isBlockedIP(nil) {
		t.Error("nil IP must be blocked")
	}
}
