package policy

import "testing"

// FuzzNormalizeHost asserts that normalizeHost never panics on arbitrary
// input and is idempotent: normalizeHost(normalizeHost(s)) ==
// normalizeHost(s). The trailing-dot trim loops to a fixed point, so a
// second application can never change the result. This matters for a
// security boundary: the same host written differently ("example.com..",
// "Example.COM.", " example.com ") must normalize to one comparable form.
// (P1-14)
func FuzzNormalizeHost(f *testing.F) {
	seeds := []string{
		"",
		"example.com",
		"EXAMPLE.COM:443",
		"example.com.",
		"example.com..",
		"  spaced.example  ",
		"2001:db8::1",
		"[2001:db8::1]:443",
		"fe80::1%eth0",
		"1.2.3.4:8080",
		"::ffff:192.0.2.1",
		"[]",
		":",
		"a:b:c",
		"exam ple.com",
		"*.example.com",
		"example.com:99999",
		"%2565xample.com",
		"0 .",
		"...",
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		once := normalizeHost(s)
		twice := normalizeHost(once)
		if twice != once {
			t.Fatalf("normalizeHost is not idempotent: input %q -> %q -> %q", s, once, twice)
		}
	})
}
