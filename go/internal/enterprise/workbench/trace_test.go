package workbench

import (
	"bytes"
	"encoding/json"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/portable"
	"io"
	"net/http"
	"testing"
)

func TestTraceCoverageExerciseAndCatalogLink(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	const path = "/api/analysis/portable"
	res := request(h, "GET", path+"/alternate")
	if res.Code != http.StatusOK || !bytes.Equal(res.Body.Bytes(), portable.TraceSample()) || request(h, "GET", "/api/analysis/crm/alternate").Code != 404 {
		t.Fatal("wrong template")
	}
	if res = request(h, "POST", path+"/alternate"); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	if request(h, "POST", path+"/alternate").Code != 409 || request(h, "POST", "/api/analysis/crm/alternate").Code != 404 {
		t.Fatal("stale template or incorrect module")
	}
	original := s.read()
	r := original.analyses["portable"].report.(portable.Report)
	if r.TraceCoverage == nil || r.TraceCoverage.Summary.Gaps != 3 || r.Summary.Calls != 3 || r.Summary.Mapped != 0 || len(original.analyses["portable"].raw) != 0 {
		t.Fatal("wrong denominator or raw spans persisted")
	}
	var out bytes.Buffer
	if err := Run([]string{"--analyze", "portable", "--input", "../portable/trace-sample.json"}, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(r)
	if err != nil || !bytes.Equal(bytes.TrimSpace(out.Bytes()), want) {
		t.Fatal("CLI and browser report differ")
	}
	for _, test := range []struct {
		name              string
		spans, gaps, late int
	}{
		{"default", 5, 3, 1}, {"before-parent", 1, 1, 0}, {"after-parent", 2, 0, 1}, {"cycle", 2, 2, 0}, {"conflict", 2, 2, 0},
	} {
		res = request(h, "GET", path+"/compare/"+test.name)
		var v struct {
			Report portable.Report `json:"report"`
		}
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &v) != nil || v.Report.TraceCoverage == nil {
			t.Fatal(test.name, res.Code)
		}
		z := v.Report.TraceCoverage.Summary
		if z.Spans != test.spans || z.Gaps != test.gaps || z.LateParents != test.late || s.read().head != original.head {
			t.Fatal(test.name, z)
		}
	}
	if request(h, "POST", "/api/analysis/catalog/sample").Code != 200 {
		t.Fatal("catalog")
	}
	w := s.read()
	if res := submitDependent(h, "portable", "", w.analyses["catalog"].digest, portable.TraceSample()); res.Code != 200 {
		t.Fatal(res.Body)
	}
	linked := s.read().analyses["portable"].report.(portable.Report)
	if linked.Summary.Mapped != 2 || linked.Summary.Pending != 1 || linked.TraceCoverage.Summary != r.TraceCoverage.Summary {
		t.Fatal("binding changed trace coverage")
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	again, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	if again.read().analyses["portable"].report != nil {
		t.Fatal("trace survived restart")
	}
}

func TestTraceTemplatePermissions(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	for _, end := range []string{"alternate", "compare/default"} {
		for role, code := range map[string]int{"operator": 200, "viewer": 403} {
			if v := protectedRequest(h, tokens[role], "GET", "/api/analysis/portable/"+end, ""); v.Code != code {
				t.Fatal(role, end, v.Code)
			}
		}
	}
	if protectedRequest(h, tokens["viewer"], "POST", "/api/analysis/portable/alternate", "").Code != 403 {
		t.Fatal("viewer loaded sample")
	}
	if protectedRequest(h, tokens["operator"], "POST", "/api/analysis/portable/alternate", "").Code != 200 {
		t.Fatal("operator failed to load sample")
	}
}
