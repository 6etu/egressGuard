package proxy

import (
	"fmt"
	"sync/atomic"
)

// Metrics is a deliberately tiny Prometheus surface (no client_golang
// dependency in Phase 1) rendered by the admin handler.
type Metrics struct {
	Requests    atomic.Int64
	Allowed     atomic.Int64
	Denied      atomic.Int64
	FailClosed  atomic.Int64
	PolicyReqs  atomic.Int64
	PolicyStale atomic.Int64
	Alerts      atomic.Int64
}

// Render produces the Prometheus text exposition format.
func (m *Metrics) Render() string {
	return fmt.Sprintf(`# HELP egressguard_requests_total Total proxied requests.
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
}