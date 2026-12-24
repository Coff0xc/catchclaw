package workbench

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/usage"
)

func TestUsageInventoryIsExactAndSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	if r := request(h, "POST", "/api/analysis/usage/sample"); r.Code != 200 || s.read().usageDeployment() != "" {
		t.Fatal("unexpected initial budget binding", r.Code)
	}
	if r := request(h, "POST", "/api/analysis/catalog/alternate"); r.Code != 200 {
		t.Fatal("sample inventory", r.Code, r.Body)
	}
	w := s.read()
	assertLinks := func(w snapshot, want string) {
		t.Helper()
		if w.analysisView("catalog").UsageDeployment != want || w.analysisView("usage").UsageDeployment != want || len(w.linkAssets()) != 0 || len(w.Cases) != 0 {
			t.Fatal("budget review changed case associations", want)
		}
	}
	assertLinks(w, "router-live")
	if err = s.close(); err != nil {
		t.Fatal(err)
	}
	again, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	h = again.handler(localHost)
	assertLinks(again.read(), "router-live")
	raw := sampleUsageInventory()
	other := bytes.ReplaceAll(raw, []byte("bind-router-live-17"), []byte("different-binding"))
	current := again.read().analyses["catalog"]
	if bytes.Equal(raw, other) || updateAnalysis(h, "catalog", current.digest, other).Code != 200 {
		t.Fatal("could not replace binding")
	}
	assertLinks(again.read(), "")
	if again.read().analyses["usage"].digest != w.analyses["usage"].digest {
		t.Fatal("detached budget report lost")
	}
	frozen := again.read().head
	if updateAnalysis(h, "catalog", current.digest, raw).Code != 409 || again.read().head != frozen {
		t.Fatal("stale upload restored old binding")
	}
}

func TestUsageComparisonsKeepFactsAndCurrentProjectionSeparate(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	const path = "/api/analysis/usage"
	if request(h, "POST", path+"/sample").Code != http.StatusOK {
		t.Fatal("usage sample")
	}
	initial := s.read()
	row := initial.analyses["usage"]
	report := row.report.(usage.Report)
	for _, test := range []struct {
		name                        string
		pending, settled, recovered int
	}{
		{"default", 0, 5, 1}, {"before-settlement", 2, 4, 1}, {"after-settlement", 0, 5, 1},
		{"conflict", 2, 4, 1}, {"missing", 7, 4, 1}, {"units", 6, 3, 1}, {"outage", 1, 5, 0}, {"recovered", 0, 5, 1}, {"policy-change", 0, 5, 1},
	} {
		res := request(h, "GET", path+"/compare/"+test.name)
		var view struct {
			Report     usage.Report `json:"report"`
			Deployment string       `json:"usage_deployment"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &view) != nil || view.Deployment != "" {
			t.Fatal("bad isolated scenario", test.name)
		}
		r := view.Report
		if r.Summary.SettledAttempts != test.settled || r.Summary.Pending != test.pending || r.Availability.Recovered != test.recovered || s.read().head != initial.head {
			t.Fatalf("%s %+v", test.name, r.Summary)
		}
		if test.name == "policy-change" && (r.FactsDigest != report.FactsDigest || r.Summary.Skipped != 2 || r.CurrentPolicy == report.CurrentPolicy) {
			t.Fatal("policy changed the evidence")
		}
	}
	earlier, err := usage.Scenario("before-settlement")
	if err != nil || updateAnalysis(h, "usage", row.digest, earlier).Code != 409 {
		t.Fatal("knowledge cutoff rolled back")
	}
	var buf bytes.Buffer
	if err = Run([]string{"--analyze", "usage", "--input", "../usage/sample.json"}, &buf, io.Discard); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(report)
	if err != nil || !bytes.Equal(bytes.TrimSpace(buf.Bytes()), raw) {
		t.Fatal("offline and workbench decisions differ")
	}
}
