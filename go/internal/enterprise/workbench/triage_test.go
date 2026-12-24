package workbench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
)

func triageExamples(t *testing.T, s *session) {
	t.Helper()
	h := s.handler(localHost)
	if v := request(h, "POST", "/api/sample"); v.Code != 200 {
		t.Fatal(v.Body)
	}
	for _, name := range []string{"catalog", "delegation", "sharing", "crm", "usage", "portable", "impact"} {
		mod := modules[name]
		response := submitDependent(h, name, "", s.read().dependencyRevision(mod), mod.sample())
		if response.Code != 200 {
			t.Fatal(name, response.Body)
		}
	}
}

func readTriage(t *testing.T, h http.Handler, q triageFilter) triagePage {
	t.Helper()
	data, err := json.Marshal(q)
	if err != nil {
		t.Fatal(err)
	}
	res := protectedRequest(h, "", "POST", "/api/triage", string(data))
	var out triagePage
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &out) != nil || bytes.Contains(res.Body.Bytes(), []byte("DEMO_PRIVATE")) {
		t.Fatal("not a safe page", res.Code)
	}
	return out
}

func TestTriageUsesOneProjectionWithoutInventingCases(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if s != nil {
			_ = s.close()
		}
	})
	h := s.handler(localHost)
	start := readTriage(t, h, triageFilter{})
	if start.Matched != 0 || len(start.Windows) != len(modules) || start.Rows == nil || start.Scopes == nil {
		t.Fatal("empty projection")
	}
	triageExamples(t, s)
	w := s.read()
	first := readTriage(t, h, triageFilter{})
	if first.Cases != 14 || first.Signals == 0 || first.Gaps == 0 || len(first.Scopes) != 2 ||
		first.Matched != first.Cases+first.Signals || len(first.Rows) != triageSize || first.Rows[0].Group != "recurrence" {
		t.Fatal("wrong initial totals", first.Cases, first.Signals, first.Matched, len(first.Scopes))
	}
	if s.read().head != w.head {
		t.Fatal("a search changed the inbox")
	}
	joined := slices.Clone(first.Rows)
	for i := 1; len(joined) < first.Matched; i++ {
		page := readTriage(t, h, triageFilter{Page: i, Revision: first.Revision})
		if len(page.Rows) == 0 || page.Revision != first.Revision || page.Size != triageSize {
			t.Fatal("broken cursor")
		}
		joined = append(joined, page.Rows...)
	}
	if len(joined) != first.Matched {
		t.Fatal("page count")
	}
	cases := map[string]bool{}
	per := map[string]int{}
	last := -1
	for _, v := range joined {
		rank := slices.Index(triageOrder, v.Group)
		if rank < last || rank < 0 || v.Subject == "" || v.At.IsZero() || v.KnownAt.IsZero() {
			t.Fatal("bad row", v)
		}
		last = rank
		if v.Domain == "cases" {
			if cases[v.CaseID] || w.byID[v.CaseID] == nil {
				t.Fatal("duplicate or synthetic case")
			}
			cases[v.CaseID] = true
		} else if v.CaseID != "" || v.Scope != w.analyses[v.Domain].scope || !v.At.Equal(w.analyses[v.Domain].at) || !v.KnownAt.Equal(w.analyses[v.Domain].knownAt) {
			t.Fatal("cross-domain inference")
		}
		per[v.Domain]++
	}
	if len(cases) != 14 || per["delegation"] != 7 || per["catalog"] != 12 || per["usage"] != 7 || per["impact"] != 0 || per["portable"] != 4 || per["crm"] != 1 || per["sharing"] == 0 {
		t.Fatal(per)
	}
	for _, win := range first.Windows {
		if win.Signals != per[win.Domain] || win.Loaded != (w.analyses[win.Domain].report != nil) {
			t.Fatal(win)
		}
	}
	if r := readTriage(t, h, triageFilter{Group: "limit", Search: "  ROUTER-live ", Domain: "usage"}); r.Matched != 7 {
		t.Fatal(r)
	}
	if r := readTriage(t, h, triageFilter{MissingOwner: true}); r.Matched != first.Unowned || r.Matched == 0 {
		t.Fatal("missing owners")
	}
	if r := readTriage(t, h, triageFilter{Group: "incomplete"}); r.Matched != first.Gaps {
		t.Fatal("wrong gap count")
	}
	scope := w.analyses["crm"].scope
	if r := readTriage(t, h, triageFilter{Domain: "crm", Scope: &scope}); r.Matched != 1 || r.Rows[0].Group != "review" {
		t.Fatal(r)
	}
	scope.Environment = "elsewhere"
	if r := readTriage(t, h, triageFilter{Scope: &scope}); r.Matched != 0 {
		t.Fatal("partial scope join")
	}
	if res := request(h, "GET", "/api/analysis/usage/compare/missing"); res.Code != 200 || !reflect.DeepEqual(first, readTriage(t, h, triageFilter{})) {
		t.Fatal("preview changed active list")
	}
	if err = s.close(); err != nil {
		t.Fatal(err)
	}
	s = nil
	again, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer again.close()
	h = again.handler(localHost)
	current := readTriage(t, h, triageFilter{})
	if current.Revision == first.Revision || current.Cases != 14 || current.Signals >= first.Signals {
		t.Fatal("transient results survived restart")
	}
	if res := protectedRequest(h, "", "POST", "/api/triage", fmt.Sprintf(`{"revision":%q,"page":1}`, first.Revision)); res.Code != 409 {
		t.Fatal("stale page", res.Code)
	}
}

func TestTriageRequiresActiveScopeAndBoundedRequest(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession("", path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	const route = "/api/triage"
	if request(h, "GET", route).Code != 401 || protectedRequest(h, tokens["operator"], "POST", "/api/analysis/catalog/sample", "").Code != 200 {
		t.Fatal("auth")
	}
	initial := s.read().head
	for _, method := range []string{"POST", "GET"} {
		v := protectedRequest(h, tokens["viewer"], method, route, "{}")
		if v.Code != 200 || !strings.Contains(v.Body.String(), `"signals":12`) || strings.Contains(v.Body.String(), "demo-eu") ||
			strings.Contains(v.Body.String(), "evidence_ref") || s.read().head != initial {
			t.Fatal("unexpected viewer projection", v.Code)
		}
	}
	for _, data := range []string{`{"page":1}`, `{"page":-1}`, `{"page":1000001}`, `{"revision":"a"}`, `{"domain":"not-a-module"}`,
		`{"group":"not-a-group"}`, `{"scope":{"tenant_id":"a"}}`, `{"search":"a","search":"b"}`, `{"unexpected":false}`,
		`{"search":"` + strings.Repeat("界", 161) + `"}`, strings.Repeat(" ", 4096) + "{}"} {
		if res := protectedRequest(h, tokens["viewer"], "POST", route, data); res.Code != 400 {
			t.Fatal("invalid request", res.Code, len(data))
		}
	}
	if r := request(Workspace{}.Handler(localHost), "GET", route); r.Code != 404 {
		t.Fatal("read-only API changed")
	}
}

func TestTriagePreservesEvidenceCeilings(t *testing.T) {
	var crm crmreview.Report
	crm.Decision = "ready_to_close"
	crm.CloseRecommended = true
	if crmSignal(crm).Group != "incomplete" {
		t.Fatal("legacy approval promoted")
	}
	for _, ex := range []struct{ name, scenario, group string }{{"portable", "default", "incomplete"}, {"impact", "missing", "incomplete"}, {"crm", "recurrence", "recurrence"}, {"usage", "before-settlement", "incomplete"}} {
		m := modules[ex.name]
		raw, err := m.scenario(ex.scenario)
		if err != nil {
			t.Fatal(ex, err)
		}
		a, err := m.evaluate(raw, snapshot{})
		if err != nil {
			t.Fatal(ex, err)
		}
		matches := 0
		a.eachSignal(func(v triageRow) {
			if v.Group == ex.group {
				matches++
			}
		})
		if matches == 0 {
			t.Fatal(ex)
		}
	}
}

func TestTriageConcurrentPublication(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	var group sync.WaitGroup
	for range 20 {
		group.Go(func() {
			var page triagePage
			rsp := request(h, "GET", "/api/triage")
			if rsp.Code != 200 || json.Unmarshal(rsp.Body.Bytes(), &page) != nil ||
				page.Matched != 0 && page.Matched != 12 || len(page.Rows) != page.Matched {
				t.Error("partial catalog")
			}
		})
	}
	if v := request(h, "POST", "/api/analysis/catalog/sample"); v.Code != 200 {
		t.Error(v.Body)
	}
	group.Wait()
}
