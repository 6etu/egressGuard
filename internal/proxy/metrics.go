package proxy

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// maxLabeledSeries bounds the (agent, verdict) series map. Agent and verdict
// vocabularies are operator-controlled today, but a hostile or buggy label
// source must never grow /metrics (or memory) without limit: past the cap,
// new pairs fold into a per-verdict "other" bucket with the agent label
// dropped — totals stay truthful, cardinality stays bounded.
//
// Precise bound: at most maxLabeledSeries agent-specific series, plus at
// most one "other" series per distinct verdict ever seen. The verdict
// vocabulary is a small closed set (allow, deny_cleartext, deny_no_rule,
// deny_port, deny_unknown_agent, deny_host_mismatch, deny_placeholder,
// fail_closed), so the map stays within maxLabeledSeries + 8 entries.
const maxLabeledSeries = 1024

// otherAgentLabel is the agent value used for every series created past the
// cardinality cap.
const otherAgentLabel = "other"

// Metrics is a deliberately tiny Prometheus surface (no client_golang
// dependency in Phase 1) rendered by the admin handler.
//
// The atomic counters below are the historical, unlabeled surface and are
// kept for backward compatibility (dashboards scrape them). The labeled
// (agent, verdict) series live behind mu and are bounded by
// maxLabeledSeries; see Inc.
type Metrics struct {
	Requests    atomic.Int64
	Allowed     atomic.Int64
	Denied      atomic.Int64
	FailClosed  atomic.Int64
	PolicyReqs  atomic.Int64
	PolicyStale atomic.Int64
	Alerts      atomic.Int64

	mu      sync.Mutex
	labeled map[labeledKey]int64
}

type labeledKey struct {
	agent   string
	verdict string
}

// Inc records one verdict for an agent in the labeled series. It is safe for
// concurrent use. Beyond maxLabeledSeries distinct pairs, new pairs are
// folded into ("other", verdict) instead of creating a series, so the map
// size is hard-bounded. Existing pairs always increment in place.
func (m *Metrics) Inc(agent, verdict string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.labeled == nil {
		m.labeled = make(map[labeledKey]int64)
	}
	k := labeledKey{agent: agent, verdict: verdict}
	if _, ok := m.labeled[k]; !ok && len(m.labeled) >= maxLabeledSeries {
		k.agent = otherAgentLabel
	}
	m.labeled[k]++
}

// labeledCount reports the number of labeled series currently held. It is a
// snapshot helper for tests and diagnostics; Render is the production path.
func (m *Metrics) labeledCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.labeled)
}

// escapeLabelValue applies Prometheus label-value escaping (backslash, quote,
// newline) so an agent/verdict string can never break the exposition format.
func escapeLabelValue(v string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	return r.Replace(v)
}

// Render produces the Prometheus text exposition format.
func (m *Metrics) Render() string {
	var b strings.Builder
	fmt.Fprintf(&b, `# HELP egressguard_requests_total Total proxied requests.
# TYPE egressguard_requests_total counter
egressguard_requests_total %d
# HELP egressguard_allowed_total Requests allowed by policy.
# TYPE egressguard_allowed_total counter
egressguard_allowed_total %d
# HELP egressguard_denied_total Requests denied by policy.
# TYPE egressguard_denied_total counter
egressguard_denied_total %d
# HELP egressguard_fail_closed_total Requests blocked by a fail-closed path.
# TYPE egressguard_fail_closed_total counter
egressguard_fail_closed_total %d
# HELP egressguard_policy_reloads_total Successful policy reloads.
# TYPE egressguard_policy_reloads_total counter
egressguard_policy_reloads_total %d
# HELP egressguard_policy_stale Reload attempted with an invalid document.
# TYPE egressguard_policy_stale counter
egressguard_policy_stale %d
# HELP egressguard_alerts_total Heuristic alerts raised.
# TYPE egressguard_alerts_total counter
egressguard_alerts_total %d
`,
		m.Requests.Load(), m.Allowed.Load(), m.Denied.Load(),
		m.FailClosed.Load(), m.PolicyReqs.Load(), m.PolicyStale.Load(), m.Alerts.Load())

	// Labeled per-(agent, verdict) series, sorted for stable scrapes/diffs.
	m.mu.Lock()
	keys := make([]labeledKey, 0, len(m.labeled))
	for k := range m.labeled {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].agent != keys[j].agent {
			return keys[i].agent < keys[j].agent
		}
		return keys[i].verdict < keys[j].verdict
	})
	if len(keys) > 0 {
		b.WriteString("# HELP egressguard_requests_by_label_total Proxied requests by agent and verdict (cardinality-bounded; overflow folds into agent=\"other\").\n")
		b.WriteString("# TYPE egressguard_requests_by_label_total counter\n")
		for _, k := range keys {
			// escapeLabelValue already applied Prometheus escaping: quote
			// manually (NOT %q, which would double-escape).
			fmt.Fprintf(&b, "egressguard_requests_by_label_total{agent=\"%s\",verdict=\"%s\"} %d\n",
				escapeLabelValue(k.agent), escapeLabelValue(k.verdict), m.labeled[k])
		}
	}
	m.mu.Unlock()
	return b.String()
}
