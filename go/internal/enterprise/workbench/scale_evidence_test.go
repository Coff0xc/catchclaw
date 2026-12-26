package workbench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// Read the archival observations, never run a host-speed threshold in CI.
func TestWorkbenchScaleEvidence(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "enterprise", "workbench-scale-windows-qpc.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report scaleEvidence
	if json.Unmarshal(raw, &report) != nil || report.Schema != "catchclaw.synthetic-workbench-read/v1" ||
		report.GOOS != "windows" || report.GOARCH != "amd64" || report.Procs != 4 || report.Reports != 3 || len(report.Runs) != 180 {
		t.Fatal("incomplete workbench scale evidence")
	}
	seen := map[string]bool{}
	listBytes := map[int]int{10: 5064, 100: 48714, 500: 242714}
	all, requests := 0, 0
	for _, m := range report.Runs {
		key := fmt.Sprintf("%d/%s/%d/%s/%d", m.Cases, m.Mode, m.Readers, m.Route, m.Trial)
		if seen[key] || m.Trial < 1 || m.Trial > 3 || listBytes[m.Cases] == 0 || report.Generate[m.Cases] <= 0 ||
			m.Readers != 1 && m.Readers != 20 || m.Mode != "ordinary" && m.Mode != "bounded" ||
			!slices.Contains([]string{"home", "list", "triage", "detail", "action"}, m.Route) ||
			m.Open <= 0 || m.Publish <= 0 || m.First.Response != m.Warm.Response {
			t.Fatalf("missing or duplicate scale condition %s", key)
		}
		seen[key] = true
		retain := m.Mode == "bounded" && m.Route == "list" && m.Cases >= 64
		if (m.Retained > 0) != retain || m.Retained < 0 || m.Retained > maxSummaryJSON || m.Route == "list" && m.First.Response != listBytes[m.Cases] {
			t.Fatalf("unexpected retained data or wire bytes for %s", key)
		}
		for i, wave := range []scaleSample{m.First, m.Warm} {
			n := m.Readers * (1 + i*4)
			if len(wave.Latency) != n || wave.Response <= 0 || wave.Retries != 0 || wave.Allocs == 0 || wave.Allocated == 0 ||
				slices.Min(wave.Latency) <= 0 || slices.Max(wave.Latency) > wave.Wall {
				t.Fatalf("incomplete scale sample for %s", key)
			}
			all += n
			requests += n
			if m.Route == "action" {
				requests += n
			}
		}
	}
	if all != 11340 || requests != 13608 {
		t.Fatalf("unexpected denominator %d/%d", all, requests)
	}
}

func TestWorkbenchScaleRecheckBeforeCachedWrite(t *testing.T) {
	path, tokens := makePolicy(t)
	s, h := scaleOpen(t, "", path)
	defer s.close()
	scaleUpload(t, h, tokens["operator"], scaleFiles(t, 100), 200)
	initial := protectedRequest(h, tokens["admin"], "GET", "/api/cases", "")
	index := s.read().summaryJSON
	if initial.Code != 200 || index == nil || len(index.rows) == 0 {
		t.Fatal("expected a prepared array")
	}
	// The current request has authenticated, but its lease is revoked
	// before any response bytes (including the first chunk) can be sent.
	revoke := s.guard(readCases, func(w http.ResponseWriter, r *http.Request) {
		policy := leasePolicy(t, path)
		for i, user := range policy.Users {
			if user.Role == "viewer" {
				policy.Users[i].Revoked = true
			}
		}
		writeLeasePolicy(t, path, policy)
		s.listCases(w, r)
	})
	res := protectedRequest(revoke, tokens["viewer"], "GET", "/api/cases", "")
	if res.Code != 401 || bytes.Contains(res.Body.Bytes(), []byte("scale-")) || bytes.Contains(res.Body.Bytes(), []byte(`"cases"`)) {
		t.Fatalf("cached response escaped its lease: %d", res.Code)
	}
	current := protectedRequest(h, tokens["admin"], "GET", "/api/cases", "")
	if current.Code != 200 || s.read().summaryJSON != index || !bytes.Contains(current.Body.Bytes(), index.rows) {
		t.Fatal("an unrelated authorized reader lost the committed cases")
	}
}
