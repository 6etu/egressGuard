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
type DetectConfig struct {
	BurstWindow          Duration  `json:"burst_window"`
	BurstLimit           int       `json:"burst_limit"`
	LargeBodyBytes       int64     `json:"large_body_bytes"`
	UploadRatioThreshold float64   `json:"upload_ratio_threshold"`
	SuspiciousTLDs       []string  `json:"suspicious_tlds"`
}

// DefaultDetectConfig is deliberately conservative: the goal is to surface
// anomalies for a human, not to block legitimate traffic.
func DefaultDetectConfig() DetectConfig {
	return DetectConfig{
		BurstWindow:          Duration{10 * time.Second},
		BurstLimit:           20,
		LargeBodyBytes:       1 << 20,
		UploadRatioThreshold: 10,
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
		if cfg.BurstLimit > 0 && e.Agent != "" {
			times := append(l.burst[e.Agent], now)
			cut := now.Add(-cfg.BurstWindow.Duration)
			kept := times[:0]
			for _, t := range times {
				if t.After(cut) {
					kept = append(kept, t)
				}
			}
			l.burst[e.Agent] = kept
			if len(kept) == cfg.BurstLimit+1 {
				add("burst", fmt.Sprintf("%d requests in %s", len(kept), cfg.BurstWindow.Duration))
			}
		}
		if cfg.LargeBodyBytes > 0 && e.ReqBytes > cfg.LargeBodyBytes {
			add("large_upload", fmt.Sprintf("%d bytes sent to %s", e.ReqBytes, e.Host))
		}
		if cfg.UploadRatioThreshold > 0 && e.ReqBytes > 0 &&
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