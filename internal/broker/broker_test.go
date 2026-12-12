package broker

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

const testPlaceholder = PlaceholderPrefix + "gh"

type staticProvider map[string]string

func (s staticProvider) Get(_ context.Context, id string) (string, error) {
	v, ok := s[id]
	if !ok {
		return "", fmt.Errorf("unknown secret %q", id)
	}
	return v, nil
}

func newTestBroker(t *testing.T, p Provider) *Broker {
	t.Helper()
	b, err := New([]Binding{{
		ID:          "gh",
		Agent:       "agent-a",
		Host:        "api.github.com",
		Path:        `/.*`,
		Methods:     []string{"GET"},
		Header:      "Authorization",
		Placeholder: PlaceholderPrefix + "gh",
		SecretID:    "gh_token",
	}}, p)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return b
}

func TestApplySubstitutesOnMatch(t *testing.T) {
	b := newTestBroker(t, staticProvider{"gh_token": "s3cr3t"})
	h := http.Header{"Authorization": []string{"Bearer " + PlaceholderPrefix + "gh"}}

	out, _, _, err := b.Apply(context.Background(), "agent-a", "GET", "api.github.com", "/user", "", h, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !out.Substituted || out.Denied {
		t.Fatalf("outcome = %+v, want substituted", out)
	}
	if got := h.Get("Authorization"); got != "Bearer s3cr3t" {
		t.Fatalf("Authorization = %q, want substituted secret", got)
	}
}

func TestApplyDeniesPlaceholderOnOtherHost(t *testing.T) {
	b := newTestBroker(t, staticProvider{"gh_token": "s3cr3t"})
	h := http.Header{"Authorization": []string{"Bearer " + PlaceholderPrefix + "gh"}}

	out, _, _, err := b.Apply(context.Background(), "agent-a", "GET", "evil.example.com", "/collect", "", h, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !out.Denied {
		t.Fatalf("outcome = %+v, want denied", out)
	}
	if got := h.Get("Authorization"); got != "Bearer "+PlaceholderPrefix+"gh" {
		t.Fatalf("header was modified on deny: %q", got)
	}
}

func TestApplyDeniesMethodMismatch(t *testing.T) {
	b := newTestBroker(t, staticProvider{"gh_token": "s3cr3t"})
	h := http.Header{"X-API-Key": []string{PlaceholderPrefix + "gh"}}

	out, _, _, err := b.Apply(context.Background(), "agent-a", "POST", "api.github.com", "/user", "", h, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !out.Denied {
		t.Fatalf("outcome = %+v, want denied for POST", out)
	}
}

func TestApplySubstitutesQueryAndBody(t *testing.T) {
	b := newTestBroker(t, staticProvider{"gh_token": "s3cr3t"})
	h := http.Header{}
	q := "token=" + PlaceholderPrefix + "gh"
	body := []byte(`{"k":"` + PlaceholderPrefix + `gh"}`)

	out, nq, nb, err := b.Apply(context.Background(), "agent-a", "GET", "api.github.com", "/x", q, h, body)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !out.Substituted {
		t.Fatalf("outcome = %+v, want substituted", out)
	}
	if strings.Contains(nq, PlaceholderPrefix) || !strings.Contains(nq, "s3cr3t") {
		t.Fatalf("query = %q, want substituted", nq)
	}
	if strings.Contains(string(nb), PlaceholderPrefix) || !strings.Contains(string(nb), "s3cr3t") {
		t.Fatalf("body = %q, want substituted", nb)
	}
}

func TestApplyIgnoresRequestsWithoutPlaceholder(t *testing.T) {
	b := newTestBroker(t, staticProvider{"gh_token": "s3cr3t"})
	h := http.Header{"Authorization": []string{"Bearer real-token"}}

	out, _, _, err := b.Apply(context.Background(), "agent-a", "GET", "api.github.com", "/user", "", h, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if out.Found || out.Denied {
		t.Fatalf("outcome = %+v, want untouched", out)
	}
	if got := h.Get("Authorization"); got != "Bearer real-token" {
		t.Fatalf("header changed: %q", got)
	}
}

func TestApplyFailsClosedOnProviderError(t *testing.T) {
	b := newTestBroker(t, staticProvider{})
	h := http.Header{"Authorization": []string{PlaceholderPrefix + "gh"}}

	out, _, _, err := b.Apply(context.Background(), "agent-a", "GET", "api.github.com", "/user", "", h, nil)
	if err == nil {
		t.Fatal("expected provider error")
	}
	if out.Substituted {
		t.Fatal("nothing must be substituted when the provider fails")
	}
}

func TestApplyDetectsAndSubstitutesEncodedPlaceholder(t *testing.T) {
	b := newTestBroker(t, staticProvider{"gh_token": "s3cr3t"})
	q := "token=" + url.QueryEscape(testPlaceholder)
	h := http.Header{}

	out, nq, _, err := b.Apply(context.Background(), "agent-a", "GET", "api.github.com", "/x", q, h, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !out.Substituted {
		t.Fatalf("outcome = %+v, want substituted for encoded testPlaceholder", out)
	}
	if !strings.Contains(nq, "s3cr3t") {
		t.Fatalf("query = %q, want the real secret", nq)
	}
	if strings.Contains(asciiLower(nq), asciiLower(url.QueryEscape(testPlaceholder))) {
		t.Fatalf("query still carries the encoded Placeholder: %q", nq)
	}
}

func TestApplyDetectsLowercaseHexEncoding(t *testing.T) {
	b := newTestBroker(t, staticProvider{"gh_token": "s3cr3t"})
	q := "token=EGRESS%5fphc_gh"
	h := http.Header{}

	out, nq, _, err := b.Apply(context.Background(), "agent-a", "GET", "api.github.com", "/x", q, h, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !out.Substituted {
		t.Fatalf("outcome = %+v, want substituted for lowercase-hex testPlaceholder", out)
	}
	if !strings.Contains(nq, "s3cr3t") {
		t.Fatalf("query = %q, want the real secret", nq)
	}
}

func TestApplyDeniesEncodedPlaceholderOnUnboundMethod(t *testing.T) {
	b := newTestBroker(t, staticProvider{"gh_token": "s3cr3t"})
	q := "token=" + url.QueryEscape(testPlaceholder)
	h := http.Header{}

	out, nq, _, err := b.Apply(context.Background(), "agent-a", "POST", "api.github.com", "/other", q, h, nil)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if !out.Denied {
		t.Fatalf("outcome = %+v, want denied", out)
	}
	if nq != q {
		t.Fatalf("query was modified on deny: %q", nq)
	}
}

func TestValidateBindingsRejectsBadDocument(t *testing.T) {
	cases := [][]Binding{
		{{ID: "x", Agent: "a", Host: "h", Placeholder: "bad", SecretID: "s", Path: ".*"}},
		{{ID: "x", Agent: "a", Host: "h", Placeholder: PlaceholderPrefix + "p", SecretID: "s", Path: "("}},
		{{ID: "x", Agent: "a", Host: "h", Placeholder: PlaceholderPrefix + "p", SecretID: "s", Path: ".*", Methods: nil}},
		{{ID: "x", Agent: "a", Host: "h", Placeholder: PlaceholderPrefix + "p", SecretID: "s", Path: ".*"}},
		{{ID: "x", Agent: "a", Host: "h", Placeholder: PlaceholderPrefix + "p", SecretID: "s", Path: ".*"}},
	}
	// last two are duplicates of each other only when passed together
	if err := ValidateBindings(cases[0]); err == nil {
		t.Error("testPlaceholder without prefix must be rejected")
	}
	if err := ValidateBindings(cases[1]); err == nil {
		t.Error("invalid path regexp must be rejected")
	}
	if err := ValidateBindings(cases[2]); err != nil {
		t.Errorf("nil methods should be valid: %v", err)
	}
	dup := append(append([]Binding{}, cases[3]...), cases[4]...)
	if err := ValidateBindings(dup); err == nil {
		t.Error("duplicate testPlaceholder must be rejected")
	}
}
