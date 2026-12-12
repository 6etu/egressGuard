package broker

import (
	"context"
	"net/http"
	"testing"
)

// FuzzPlaceholderScan asserts that scanning and substituting arbitrary
// attacker-controlled strings (headers, path, query, body) never panics.
//
// There is no exported HasPlaceholder helper: detection lives in
// containsPlaceholder (the scan primitive Apply uses), so this target
// exercises containsPlaceholder/replacePlaceholder* directly and Apply in
// both the matching-binding case (api.github.com, substitution path) and
// the foreign-host case (evil.example, deny path). Seeds cover the known
// evasion shapes (percent-encoding, double-encoding, JSON unicode escapes,
// HTML entities) and also run as unit tests in the normal suite. (P1-14)
func FuzzPlaceholderScan(f *testing.F) {
	b, err := New([]Binding{{
		ID:          "gh",
		Agent:       "agent-a",
		Host:        "api.github.com",
		Path:        `/.*`,
		Methods:     []string{"GET"},
		Header:      "Authorization",
		Placeholder: PlaceholderPrefix + "gh",
		SecretID:    "gh_token",
	}}, staticProvider{"gh_token": "s3cr3t"})
	if err != nil {
		f.Fatalf("New: %v", err)
	}

	seeds := []string{
		"",
		"plain",
		testPlaceholder,
		"Bearer " + testPlaceholder,
		"%45GRESS_PHC_gh",
		"%2545GRESS_PHC_gh",
		`\u0045GRESS_PHC_gh`,
		"&#69;GRESS_PHC_gh",
		"&#x45;GRESS_PHC_gh",
		"%",
		`\u00`,
		"&#xZZ;",
		"egress_phc_gh",
		"EGRESS_PHC_",
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, s string) {
		_ = containsPlaceholder(s, testPlaceholder)
		_ = replacePlaceholderRaw(s, testPlaceholder, "x")
		_ = replacePlaceholder(s, testPlaceholder, "x")

		h := http.Header{"Authorization": []string{"Bearer " + s}}
		_, _, _, _ = b.Apply(context.Background(), "agent-a", "GET",
			"api.github.com", "/", "q="+s, h, []byte(s))

		h2 := http.Header{"Authorization": []string{s}}
		_, _, _, _ = b.Apply(context.Background(), "agent-a", "GET",
			"evil.example", "/", s, h2, []byte(s))

		_ = b.HasBindingForHost("agent-a", s)
	})
}
