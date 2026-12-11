package vulndb

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeOSV points osvAPIBase at an httptest server for one test.
func fakeOSV(t *testing.T, h http.HandlerFunc) {
	t.Helper()
	srv := httptest.NewServer(h)
	old := osvAPIBase
	osvAPIBase = srv.URL
	t.Cleanup(func() {
		osvAPIBase = old
		srv.Close()
	})
}

func TestQueryPackageSendsPackageAndDecodesVulns(t *testing.T) {
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/query" {
			t.Errorf("got %s %s, want POST /query", r.Method, r.URL.Path)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
		var req osvQueryRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if req.Version != "1.4.0" || req.Package.Name != "github.com/gin-gonic/gin" || req.Package.Ecosystem != "Go" {
			t.Errorf("unexpected request %+v", req)
		}
		_, _ = io.WriteString(w, `{"vulns":[{"id":"GHSA-xxxx","summary":"s","severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N"}],"references":[{"type":"WEB","url":"https://example.test"}]}]}`)
	})

	vulns, err := QueryPackage(Package{Name: "github.com/gin-gonic/gin", Ecosystem: "Go", Version: "1.4.0"})
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 1 || vulns[0].ID != "GHSA-xxxx" {
		t.Fatalf("vulns = %+v", vulns)
	}
	if len(vulns[0].Severity) != 1 || vulns[0].Severity[0].Type != "CVSS_V3" {
		t.Errorf("severity not decoded: %+v", vulns[0].Severity)
	}
	if len(vulns[0].References) != 1 || vulns[0].References[0].URL != "https://example.test" {
		t.Errorf("references not decoded: %+v", vulns[0].References)
	}
}

func TestQueryPackageNoVulns(t *testing.T) {
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	})
	vulns, err := QueryPackage(Package{Name: "x", Ecosystem: "Go"})
	if err != nil {
		t.Fatal(err)
	}
	if len(vulns) != 0 {
		t.Fatalf("want no vulns, got %+v", vulns)
	}
}

func TestQueryPackageNon200IsError(t *testing.T) {
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad ecosystem", http.StatusBadRequest)
	})
	_, err := QueryPackage(Package{Name: "x", Ecosystem: "Nope"})
	if err == nil || !strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "bad ecosystem") {
		t.Fatalf("want 400 error with body, got %v", err)
	}
}

func TestQueryPackageBadJSONIsError(t *testing.T) {
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{not json`)
	})
	if _, err := QueryPackage(Package{Name: "x", Ecosystem: "Go"}); err == nil || !strings.Contains(err.Error(), "decode") {
		t.Fatalf("want decode error, got %v", err)
	}
}

func TestQueryPackageUnreachableIsError(t *testing.T) {
	old := osvAPIBase
	osvAPIBase = "http://127.0.0.1:1" // nothing listens on port 1
	t.Cleanup(func() { osvAPIBase = old })
	if _, err := QueryPackage(Package{Name: "x", Ecosystem: "Go"}); err == nil {
		t.Fatal("want connection error")
	}
}

func TestQueryBatchKeysResultsByNameAndVersion(t *testing.T) {
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/querybatch" {
			t.Errorf("path = %s, want /querybatch", r.URL.Path)
		}
		var req struct {
			Queries []osvQueryRequest `json:"queries"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatalf("decode request: %v", err)
		}
		if len(req.Queries) != 2 || req.Queries[1].Package.Name != "b" || req.Queries[1].Version != "2.0.0" {
			t.Errorf("unexpected queries %+v", req.Queries)
		}
		// OSV returns results in query order; batch results carry only id + modified.
		_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"OSV-A","modified":"2026-01-01T00:00:00Z"}]},{}]}`)
	})

	out, err := QueryBatch([]Package{
		{Name: "a", Ecosystem: "npm", Version: "1.0.0"},
		{Name: "b", Ecosystem: "npm", Version: "2.0.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := out["a@1.0.0"]; len(got) != 1 || got[0].ID != "OSV-A" {
		t.Errorf("a@1.0.0 = %+v", got)
	}
	if got, ok := out["b@2.0.0"]; !ok || len(got) != 0 {
		t.Errorf("b@2.0.0 = %+v (present=%v), want present and empty", got, ok)
	}
}

func TestQueryBatchIgnoresExtraResults(t *testing.T) {
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"results":[{"vulns":[{"id":"OSV-A"}]},{"vulns":[{"id":"OSV-EXTRA"}]}]}`)
	})
	out, err := QueryBatch([]Package{{Name: "a", Ecosystem: "npm", Version: "1.0.0"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 {
		t.Fatalf("want 1 key, got %v", out)
	}
}

func TestQueryBatchNon200IsError(t *testing.T) {
	fakeOSV(t, func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"code":3,"message":"Too many queries."}`, http.StatusBadRequest)
	})
	_, err := QueryBatch([]Package{{Name: "a", Ecosystem: "npm", Version: "1.0.0"}})
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("want 400 error, got %v", err)
	}
}
