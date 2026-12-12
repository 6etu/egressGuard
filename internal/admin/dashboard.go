package admin

import (
	"embed"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/egressguard/egressguard/internal/audit"
	"github.com/egressguard/egressguard/internal/proxy"
)

//go:embed assets/dashboard.html assets/dashboard.js assets/dashboard.css
var dashboardFS embed.FS

// dashboardCSP has no 'unsafe-inline' and no nonce: JS/CSS are external assets.
const dashboardCSP = "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"

// dashboardHandler serves the embedded UI and the export endpoints. It is
// mounted behind the same Host/Origin/token guard as the rest of the admin API.
func dashboardHandler(p *proxy.Proxy) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		raw, err := dashboardFS.ReadFile("assets/dashboard.html")
		if err != nil {
			http.Error(w, "dashboard asset missing", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", dashboardCSP)
		_, _ = w.Write(raw)
	})

	mux.HandleFunc("/assets/dashboard.js", func(w http.ResponseWriter, r *http.Request) {
		serveAsset(w, "assets/dashboard.js", "text/javascript; charset=utf-8")
	})
	mux.HandleFunc("/assets/dashboard.css", func(w http.ResponseWriter, r *http.Request) {
		serveAsset(w, "assets/dashboard.css", "text/css; charset=utf-8")
	})

	mux.HandleFunc("/requests.json", func(w http.ResponseWriter, r *http.Request) {
		agent, verdict := r.URL.Query().Get("agent"), r.URL.Query().Get("verdict")
		writeJSON(w, map[string]any{
			"requests": filterEntries(p.Recent(), agent, verdict),
			"alerts":   p.Alerts(),
		})
	})

	mux.HandleFunc("/export.json", func(w http.ResponseWriter, r *http.Request) {
		agent, verdict := r.URL.Query().Get("agent"), r.URL.Query().Get("verdict")
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="egressguard.json"`)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(filterEntries(p.Recent(), agent, verdict))
	})

	mux.HandleFunc("/export.csv", func(w http.ResponseWriter, r *http.Request) {
		agent, verdict := r.URL.Query().Get("agent"), r.URL.Query().Get("verdict")
		w.Header().Set("Content-Type", "text/csv")
		w.Header().Set("Content-Disposition", `attachment; filename="egressguard.csv"`)
		cw := csv.NewWriter(w)
		_ = cw.Write([]string{
			"ts", "agent", "method", "host", "port", "path", "query_sha256",
			"req_bytes", "resp_bytes", "status", "verdict", "rule",
			"binding", "placeholder", "req_sha256", "duration_ms", "err",
		})
		for _, e := range filterEntries(p.Recent(), agent, verdict) {
			_ = cw.Write([]string{
				csvSafe(e.TS), csvSafe(e.Agent), csvSafe(e.Method), csvSafe(e.Host),
				strconv.Itoa(e.Port), csvSafe(e.Path), csvSafe(e.QuerySHA256),
				strconv.FormatInt(e.ReqBytes, 10), strconv.FormatInt(e.RespBytes, 10),
				strconv.Itoa(e.Status), csvSafe(e.Verdict), csvSafe(e.Rule),
				csvSafe(e.Binding), strconv.FormatBool(e.Placeholder), csvSafe(e.ReqSHA256),
				strconv.FormatInt(e.DurationMS, 10), csvSafe(e.Err),
			})
		}
		cw.Flush()
	})

	return mux
}

func serveAsset(w http.ResponseWriter, name, contentType string) {
	raw, err := dashboardFS.ReadFile(name)
	if err != nil {
		http.Error(w, "asset missing", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	_, _ = w.Write(raw)
}

// csvSafe prefixes a formula-injection lead with an apostrophe. Leading
// spaces/tabs are skipped for detection (" =cmd" must not slip through),
// but the apostrophe is prepended to the original string.
func csvSafe(v string) string {
	if v == "" {
		return v
	}
	trimmed := strings.TrimLeft(v, " 	\r\n")
	if trimmed == "" {
		return v
	}
	switch trimmed[0] {
	case '=', '+', '-', '@', '	', '\r', '|', '%':
		return "'" + v
	}
	return v
}

func filterEntries(in []audit.Entry, agent, verdict string) []audit.Entry {
	out := make([]audit.Entry, 0, len(in))
	for _, e := range in {
		if agent != "" && e.Agent != agent {
			continue
		}
		if verdict != "" && e.Verdict != verdict {
			continue
		}
		out = append(out, e)
	}
	return out
}
