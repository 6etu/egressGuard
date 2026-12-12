package admin

import (
	"net/http"
	"strings"
	"testing"
)

func TestDashboardIsServed(t *testing.T) {
	srv := newTestAdmin(t, Options{AllowedHosts: []string{"127.0.0.1", "localhost"}})

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/html") {
		t.Fatalf("content-type = %q, want text/html", ct)
	}
}

func TestDashboardInheritsHostGuard(t *testing.T) {
	srv := newTestAdmin(t, Options{AllowedHosts: []string{"127.0.0.1"}})
	req, _ := http.NewRequest("GET", srv.URL+"/", nil)
	req.Host = "evil.attacker.tld"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("rebinding Host on dashboard -> %d, want 400", resp.StatusCode)
	}
}

func TestExportCSV(t *testing.T) {
	srv := newTestAdmin(t, Options{AllowedHosts: []string{"127.0.0.1"}})
	resp, err := http.Get(srv.URL + "/export.csv")
	if err != nil {
		t.Fatalf("GET /export.csv: %v", err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/csv") {
		t.Fatalf("content-type = %q, want text/csv", ct)
	}
	if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
		t.Fatalf("content-disposition = %q, want attachment", cd)
	}
}

func TestRequestsJSON(t *testing.T) {
	srv := newTestAdmin(t, Options{AllowedHosts: []string{"127.0.0.1"}})
	resp, err := http.Get(srv.URL + "/requests.json")
	if err != nil {
		t.Fatalf("GET /requests.json: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}
