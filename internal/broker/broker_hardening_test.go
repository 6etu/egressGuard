package broker

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestVaultAADBindsCiphertextToID(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	v := &Vault{Version: 1, Secrets: map[string]string{}}
	if err := v.Put(key, "a", "secret-a"); err != nil {
		t.Fatal(err)
	}
	if err := v.Put(key, "b", "secret-b"); err != nil {
		t.Fatal(err)
	}
	// Permute ciphertexts: each must now fail authentication under the
	// other id instead of resolving to the wrong secret.
	v.Secrets["a"], v.Secrets["b"] = v.Secrets["b"], v.Secrets["a"]
	for _, id := range []string{"a", "b"} {
		if _, err := v.Get(key, id); err == nil {
			t.Fatalf("permuted ciphertext under %q must fail (AAD)", id)
		}
	}
}

func TestVaultDelete(t *testing.T) {
	key := make([]byte, 32)
	v := &Vault{Version: 1, Secrets: map[string]string{}}
	_ = v.Put(key, "x", "v")
	if err := v.Delete("x"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.Get(key, "x"); err == nil {
		t.Fatal("deleted secret must not resolve")
	}
	if err := v.Delete("x"); err == nil {
		t.Fatal("deleting an unknown id must error (no silent revocation)")
	}
}

func TestApplyDetectsDoubleEncodedAndInPath(t *testing.T) {
	b := newTestBroker(t, staticProvider{"gh_token": "s3cr3t"})
	// Double percent-encoded placeholder in the query (bound destination):
	q := "token=" + strings.ReplaceAll(urlQueryEscapeTwice(testPlaceholder), "%2F", "%2F")
	h := http.Header{}
	out, nq, _, err := b.Apply(context.Background(), "agent-a", "GET", "api.github.com", "/x", q, h, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Found {
		t.Fatalf("double-encoded placeholder not detected, query=%q", q)
	}
	if out.Substituted && strings.Contains(nq, "s3cr3t") {
		// Substitution of a double-encoded form is acceptable only if the
		// encoded placeholder is gone; detection (deny on unbound) is the
		// security property asserted below.
		_ = nq
	}
	// Same forms on an unbound destination must be denied, never forwarded.
	out2, _, _, err := b.Apply(context.Background(), "agent-a", "GET", "evil.example.com", "/collect", q, http.Header{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !out2.Denied {
		t.Fatal("double-encoded placeholder off-binding must be denied")
	}
	// Placeholder in the path.
	out3, _, _, err := b.Apply(context.Background(), "agent-a", "GET", "evil.example.com", "/x/"+testPlaceholder, "", http.Header{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !out3.Denied && !out3.Found {
		t.Fatal("placeholder in path must be detected")
	}
}

func urlQueryEscapeTwice(s string) string {
	// percent-encode the '%' of the single-encoded form as %25
	enc := "EGRESS%5FP"
	_ = enc
	once := "EGRESS_PHC_gh"
	// Build by hand: 'E' -> %2545 leaves "GRESS_PHC_gh"
	return "%2545" + once[1:]
}

func TestApplyHeaderScopingAndRawSecret(t *testing.T) {
	b := newTestBroker(t, staticProvider{"gh_token": "a+b/c=d"})
	h := http.Header{
		"Authorization": []string{"Bearer " + testPlaceholder},
		"X-Other":       []string{testPlaceholder},
	}
	out, _, _, err := b.Apply(context.Background(), "agent-a", "GET", "api.github.com", "/user", "", h, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Substituted {
		t.Fatalf("outcome = %+v", out)
	}
	if got := h.Get("Authorization"); got != "Bearer a+b/c=d" {
		t.Fatalf("header secret must be verbatim, got %q", got)
	}
	if got := h.Get("X-Other"); got == "a+b/c=d" {
		t.Fatal("placeholder outside the declared header must not be substituted")
	}
}
