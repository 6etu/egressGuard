package audit

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Duration accepts either a Go duration string ("10s") or a nanosecond count,
// so the JSON config stays readable.
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalJSON(b []byte) error {
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return err
		}
		dd, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", s, err)
		}
		d.Duration = dd
		return nil
	}
	var n int64
	if err := json.Unmarshal(b, &n); err != nil {
		return err
	}
	d.Duration = time.Duration(n)
	return nil
}

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.Duration.String()) }

// DetectConfig tunes the exfiltration heuristics. Zero values fall back to
// DefaultDetectConfig.
//
// BurstEnabled / UploadRatioEnabled are explicit on/off switches (P1-13):
// nil means "default" (enabled, see DefaultDetectConfig), a non-nil pointer
// to false disables the heuristic even when its numeric threshold is set.
// Pointers are required because the numeric fields use 0 as "unset", so a
// plain bool could not distinguish "disabled" from "not configured" once
// withDefaults fills the defaults in.
type DetectConfig struct {
	BurstWindow          Duration `json:"burst_window"`
	BurstLimit           int      `json:"burst_limit"`
	BurstEnabled         *bool    `json:"burst_enabled,omitempty"`
	LargeBodyBytes       int64    `json:"large_body_bytes"`
	UploadRatioThreshold float64  `json:"upload_ratio_threshold"`
	UploadRatioEnabled   *bool    `json:"upload_ratio_enabled,omitempty"`
	SuspiciousTLDs       []string `json:"suspicious_tlds"`
}

// minUploadRatioBytes is the floor below which the upload_ratio heuristic
// never fires (P1-13): small requests with a skewed up/down ratio are noise,
// not exfiltration signals.
const minUploadRatioBytes = 64 << 10

func boolPtr(b bool) *bool { return &b }

// enabled reports whether an optional on/off switch is on. A nil switch
// means "enabled" (the default), matching DefaultDetectConfig.
func enabled(p *bool) bool { return p == nil || *p }

// DefaultDetectConfig is deliberately conservative: the goal is to surface
// anomalies for a human, not to block legitimate traffic.
func DefaultDetectConfig() DetectConfig {
	return DetectConfig{
		BurstWindow:          Duration{10 * time.Second},
		BurstLimit:           20,
		BurstEnabled:         boolPtr(true),
		LargeBodyBytes:       1 << 20,
		UploadRatioThreshold: 10,
		UploadRatioEnabled:   boolPtr(true),
		SuspiciousTLDs: []string{
			"pastebin.com", "paste.ee", "transfer.sh", "file.io", "0x0.st",
			"webhook.site", "requestbin.net", "pipedream.net", "ngrok.io",
			"ngrok-free.app", "trycloudflare.com", "burpcollaborator.net",
			"oastify.com", "dnslog.cn", "interact.sh", "glot.io", "termbin.com",
		},
	}
}

func (c DetectConfig) withDefaults() DetectConfig {
	d := DefaultDetectConfig()
	if c.BurstWindow.Duration > 0 {
		d.BurstWindow = c.BurstWindow
	}
	if c.BurstLimit > 0 {
		d.BurstLimit = c.BurstLimit
	}
	if c.LargeBodyBytes > 0 {
		d.LargeBodyBytes = c.LargeBodyBytes
	}
	if c.UploadRatioThreshold > 0 {
		d.UploadRatioThreshold = c.UploadRatioThreshold
	}
	// Explicit switches survive defaulting: only a non-nil value overrides
	// the default. (A plain bool could not express "disabled" here, hence
	// the *bool fields.)
	if c.BurstEnabled != nil {
		d.BurstEnabled = c.BurstEnabled
	}
	if c.UploadRatioEnabled != nil {
		d.UploadRatioEnabled = c.UploadRatioEnabled
	}
	if len(c.SuspiciousTLDs) > 0 {
		d.SuspiciousTLDs = c.SuspiciousTLDs
	}
	return d
}

// Alert is one heuristic finding. Alerts are audit events too: they are written
// as JSON lines and kept in the in-memory ring for the dashboard.
type Alert struct {
	TS      string `json:"ts"`
	Agent   string `json:"agent,omitempty"`
	Kind    string `json:"kind"`
	Detail  string `json:"detail"`
	Host    string `json:"host,omitempty"`
	Verdict string `json:"verdict,omitempty"`

	// Type distinguishes persisted alerts from persisted request entries
	// ("alert" vs "request") when both are appended to the same JSONL file
	// (P1-13). It is set only on the persisted/marshalled form; the
	// in-memory ring keeps Type empty.
	Type string `json:"type,omitempty"`
}

// detectAlerts evaluates one entry. Callers must hold the logger lock.
func (l *Logger) detectAlerts(e Entry, now time.Time) []Alert {
	cfg := l.detect
	var out []Alert
	add := func(kind, detail string) {
		out = append(out, Alert{
			TS: e.TS, Agent: e.Agent, Kind: kind, Detail: detail,
			Host: e.Host, Verdict: e.Verdict,
		})
	}

	if e.Verdict == "allow" || e.Verdict == "deny_placeholder" {
		if enabled(cfg.BurstEnabled) && cfg.BurstLimit > 0 && e.Agent != "" {
			times := append(l.burst[e.Agent], now)
			cut := now.Add(-cfg.BurstWindow.Duration)
			kept := times[:0]
			for _, t := range times {
				if t.After(cut) {
					kept = append(kept, t)
				}
			}
			l.burst[e.Agent] = kept
			// Alert again at every multiple of the limit (limit+1,
			// 2*limit+1, ...) instead of only once: an ongoing burst
			// stays visible rather than going silent after the first
			// crossing (P1-13).
			if n := len(kept); n > cfg.BurstLimit && (n-1)%cfg.BurstLimit == 0 {
				add("burst", fmt.Sprintf("%d requests in %s", n, cfg.BurstWindow.Duration))
			}
		}
		if cfg.LargeBodyBytes > 0 && e.ReqBytes > cfg.LargeBodyBytes {
			add("large_upload", fmt.Sprintf("%d bytes sent to %s", e.ReqBytes, e.Host))
		}
		// P1-13: never fire below 64 KiB uploaded — tiny skewed uploads are
		// noise. The explicit switch disables the heuristic entirely.
		if enabled(cfg.UploadRatioEnabled) && cfg.UploadRatioThreshold > 0 &&
			e.ReqBytes >= minUploadRatioBytes &&
			float64(e.RespBytes) < float64(e.ReqBytes)/cfg.UploadRatioThreshold {
			add("upload_ratio", fmt.Sprintf("%d bytes up / %d bytes down", e.ReqBytes, e.RespBytes))
		}
	}

	if cfg.isSuspiciousHost(e.Host) {
		add("suspicious_destination", "host matches a paste/collaborator-style domain")
	}
	return out
}

func (c DetectConfig) isSuspiciousHost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, t := range c.SuspiciousTLDs {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		if host == t || strings.HasSuffix(host, "."+t) {
			return true
		}
	}
	return false
}
