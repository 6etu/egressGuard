package proxy

import (
	"fmt"
	"strings"
	"testing"
)

// TestMetricsLabeledIncAndRender covers the (agent, verdict) labeled counter:
// increments keyed by both labels, Prometheus text rendering with the labels
// visible, and the legacy unlabeled counters untouched by Inc.
func TestMetricsLabeledIncAndRender(t *testing.T) {
	m := &Metrics{}
	m.Inc("agent-a", "allow")
	m.Inc("agent-a", "allow")
	m.Inc("agent-a", "deny_no_rule")
	m.Inc("agent-b", "allow")
	m.Inc("", "deny_unknown_agent")

	got := m.Render()
	for _, want := range []string{
		`# HELP egressguard_requests_by_label_total`,
		`# TYPE egressguard_requests_by_label_total counter`,
		`egressguard_requests_by_label_total{agent="agent-a",verdict="allow"} 2`,
		`egressguard_requests_by_label_total{agent="agent-a",verdict="deny_no_rule"} 1`,
		`egressguard_requests_by_label_total{agent="agent-b",verdict="allow"} 1`,
		`egressguard_requests_by_label_total{agent="",verdict="deny_unknown_agent"} 1`,
		// Legacy atomics still rendered (compat).
		`egressguard_requests_total 0`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("Render() missing %q\n---\n%s", want, got)
		}
	}
	// Deterministic order: sorting by agent then verdict keeps /metrics
	// diffable across scrapes.
	if strings.Index(got, `agent-a",verdict="allow"`) > strings.Index(got, `agent-a",verdict="deny_no_rule"`) {
		t.Fatalf("Render() lines not sorted by (agent, verdict):\n%s", got)
	}
}

// TestMetricsLabeledCardinalityCap covers the hard bound: once the map hits
// maxLabeledSeries distinct (agent, verdict) pairs, new pairs fold into the
// per-verdict "other" bucket (agent label dropped) and the map never grows
// past the cap.
func TestMetricsLabeledCardinalityCap(t *testing.T) {
	m := &Metrics{}
	for i := 0; i < maxLabeledSeries; i++ {
		m.Inc(fmt.Sprintf("agent-%d", i), "allow")
	}
	// Map is full: a new pair must NOT create a new series.
	m.Inc("agent-overflow", "allow")
	m.Inc("agent-overflow-2", "deny_no_rule")
	// An already-known pair still increments in place.
	m.Inc("agent-0", "allow")

	// Contract: at most maxLabeledSeries agent-specific series, plus at
	// most one "other" series per distinct verdict (closed, tiny vocabulary).
	// The map must be BOUNDED and STOP GROWING once every overflow verdict
	// has its bucket — replaying the same overflows adds nothing.
	if n := m.labeledCount(); n > maxLabeledSeries+16 {
		t.Fatalf("labeled series = %d, want <= cap+verdict buckets (%d)", n, maxLabeledSeries+16)
	}
	stable := m.labeledCount()
	m.Inc("agent-overflow", "allow")
	m.Inc("agent-overflow-2", "deny_no_rule")
	if n := m.labeledCount(); n != stable {
		t.Fatalf("labeled series grew on replayed overflow: %d -> %d (not bounded)", stable, n)
	}
	got := m.Render()
	for _, want := range []string{
		// 2 each: one overflow before the stability snapshot + one replay after.
		`egressguard_requests_by_label_total{agent="other",verdict="allow"} 2`,
		`egressguard_requests_by_label_total{agent="other",verdict="deny_no_rule"} 2`,
		`egressguard_requests_by_label_total{agent="agent-0",verdict="allow"} 2`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("Render() missing %q\n---\n%s", want, got)
		}
	}
	if strings.Contains(got, "agent-overflow") {
		t.Fatalf("overflow agent leaked as its own series:\n%s", got)
	}
	// Bound verdict cardinality too: a brand-new verdict overflows into
	// other/<verdict> rather than creating an agent series — still bounded
	// (one extra bucket for this one new verdict, then stable).
	m.Inc("agent-new", "some_new_verdict")
	if n := m.labeledCount(); n > stable+1 {
		t.Fatalf("labeled series after new verdict = %d, want <= %d", n, stable+1)
	}
	if !strings.Contains(m.Render(), `egressguard_requests_by_label_total{agent="other",verdict="some_new_verdict"} 1`) {
		t.Fatalf("new verdict must fold into other/<verdict>:\n%s", m.Render())
	}
}

// TestMetricsLabeledEscapesLabels: agent/verdict values are operator-controlled
// strings, but a quote/backslash/newline must never break the exposition
// format (a broken line desynchronises the whole scrape).
func TestMetricsLabeledEscapesLabels(t *testing.T) {
	m := &Metrics{}
	m.Inc("a\"b\\c\nd", "allow")
	got := m.Render()
	if !strings.Contains(got, `agent="a\"b\\c\nd"`) {
		t.Fatalf("label value not escaped:\n%s", got)
	}
	// No raw newline inside the label value: the line count stays exact.
	if strings.Contains(got, "a\"b\\c\nd\",verdict") {
		t.Fatalf("raw newline leaked into exposition:\n%s", got)
	}
}
