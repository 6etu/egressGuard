package proxy

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestHandlerErrNeverLeaksURL(t *testing.T) {
	u, _ := url.Parse("https://api.example.com/x?token=supersecretvalue")
	err := &url.Error{Op: "Get", URL: u.String(), Err: &url.Error{Op: "dial", URL: u.String()}}
	got := handlerErr(err)
	if strings.Contains(got, "supersecret") || strings.Contains(got, "api.example") {
		t.Fatalf("handlerErr leaked URL: %q", got)
	}
	if !strings.Contains(got, "Get") {
		t.Fatalf("handlerErr = %q, want op label", got)
	}
}

func TestCopyHeadersStripsConnectionNamedAndForwarded(t *testing.T) {
	src := http.Header{}
	src.Set("Connection", "X-Evil")
	src.Set("X-Evil", "payload")
	src.Set("X-Forwarded-Host", "spoofed")
	src.Set("Forwarded", "for=spoofed")
	src.Set("X-Keep", "yes")
	dst := http.Header{}
	copyHeaders(dst, src)
	if dst.Get("X-Evil") != "" || dst.Get("X-Forwarded-Host") != "" || dst.Get("Forwarded") != "" {
		t.Fatalf("hop-by-hop/forwarded headers leaked: %v", dst)
	}
	if dst.Get("X-Keep") != "yes" {
		t.Fatalf("legitimate header dropped: %v", dst)
	}
}

func TestHeaderContainsToken(t *testing.T) {
	h := http.Header{"Location": []string{"/x?t=abcsecret"}}
	if !headerContainsToken(h, "abcsecret") {
		t.Fatal("token in header value must be detected")
	}
	if headerContainsToken(h, "other") || headerContainsToken(nil, "abcsecret") {
		t.Fatal("false positive")
	}
}
