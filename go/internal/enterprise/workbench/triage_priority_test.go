package workbench

import (
	"net/http"
	"reflect"
	"testing"
)

func allPriorityPages(t *testing.T, h http.Handler, prioritized int) []triageRow {
	t.Helper()
	first := readTriage(t, h, triageFilter{})
	if first.Prioritized != prioritized || first.Matched <= first.Size || first.Cases != 14 {
		t.Fatal("expected a mixed queue spanning multiple pages", first.Prioritized, first.Matched)
	}
	rows := first.Rows
	for i := 1; len(rows) < first.Matched; i++ {
		p := readTriage(t, h, triageFilter{Page: i, Revision: first.Revision})
		if len(p.Rows) == 0 || p.Revision != first.Revision || p.Matched != first.Matched || p.Prioritized != prioritized {
			t.Fatal("unstable priority cursor", i)
		}
		rows = append(rows, p.Rows...)
	}
	if len(rows) != first.Matched {
		t.Fatal("page overflow")
	}
	return rows
}

func TestPriorityOrderingAndSearchAcrossMixedPages(t *testing.T) {
	s, err := newSession(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.close() })
	h := s.handler(localHost)
	triageExamples(t, s)
	cases := make(map[string]triageRow)
	var before, after []triageRow
	for _, row := range allPriorityPages(t, h, 0) {
		if row.Domain == "cases" {
			cases[row.CaseID] = row
		} else {
			before = append(before, row)
		}
	}
	mod := modules["priority"]
	if res := submitDependent(h, "priority", "", s.read().dependencyRevision(mod), mod.sample()); res.Code != http.StatusOK {
		t.Fatal(res.Code, res.Body)
	}
	last, count := -1, 0
	for _, row := range allPriorityPages(t, h, 13) {
		if row.band() < last {
			t.Fatal("urgency changed direction across the cursor")
		}
		last = row.band()
		if row.Domain != "cases" {
			after = append(after, row)
			continue
		}
		if row.Priority != nil {
			count++
			row.Priority = nil
		}
		if orig, ok := cases[row.CaseID]; !ok || !reflect.DeepEqual(orig, row) {
			t.Fatal("case duplicated, changed or invented", row.CaseID)
		}
		delete(cases, row.CaseID)
	}
	if count != 13 || len(cases) != 0 || !reflect.DeepEqual(before, after) {
		t.Fatal("context changed the evidence or independent findings")
	}
	found := readTriage(t, h, triageFilter{Search: "VERIFY_URGENT"})
	if found.Matched == 0 || found.Matched > found.Size {
		t.Fatal("missing or overly broad priority search")
	}
	unknown := false
	for _, row := range found.Rows {
		if row.Priority == nil || row.Priority.Lane != "verify_urgent" {
			t.Fatal("unrelated search result")
		}
		unknown = unknown || row.Subject == "mcp-unknown"
	}
	if !unknown {
		t.Fatal("expected critical service with missing version")
	}
}
