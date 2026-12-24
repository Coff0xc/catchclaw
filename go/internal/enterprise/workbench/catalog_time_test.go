package workbench

import (
	"bytes"
	"maps"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

func hasAssetCase(w snapshot, id string) bool {
	return slices.ContainsFunc(w.linkAssets(), func(link assetLink) bool { return link.CaseID == id })
}

func TestCatalogLateKnowledgeDoesNotLeakIntoCaseLinks(t *testing.T) {
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	for _, target := range []string{"/api/sample", "/api/analysis/catalog/sample"} {
		if res := request(h, "POST", target); res.Code != 200 {
			t.Fatal(res.Code, res.Body)
		}
	}
	id := subjectID(t, s, "support-mcp")
	other := subjectID(t, s, "mcp-live")
	check := func(s *session, want bool) {
		t.Helper()
		w := s.read()
		if hasAssetCase(w, id) != want || !hasAssetCase(w, other) {
			t.Fatalf("expected visible support case %v and unrelated supplier case", want)
		}
	}
	check(s, true)
	// Known a minute after the catalog cutoff, despite being the earliest
	// effective ingress finding. The headline event is still at 12:31.
	late := testSamples(t)[1]
	late.Raw = bytes.Replace(late.Raw, []byte(`"known_at":"2026-12-20T12:01:00Z"`), []byte(`"known_at":"2026-12-20T12:32:00Z"`), 1)
	if res := request(h, "POST", "/api/reports", late); res.Code != 200 {
		t.Fatal(res.Body)
	}
	w := s.read()
	r := w.analyses["catalog"]
	c := w.byID[id]
	if c.At.After(r.at) || c.Events[0].KnownAt.After(r.knownAt) || !slices.ContainsFunc(c.Events, func(e Event) bool {
		return e.At.Before(c.At) && e.KnownAt.After(r.knownAt)
	}) {
		t.Fatal("fixture did not exercise a later-known earlier event")
	}
	check(s, false)
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	check(s, false)
	next := bytes.Replace(catalog.Sample(), []byte(`"known_at": "2026-12-20T12:31:00Z"`), []byte(`"known_at": "2026-12-20T12:32:00Z"`), 1)
	if res := updateAnalysis(s.handler(localHost), "catalog", r.digest, next); res.Code != 200 {
		t.Fatal(res.Body)
	}
	check(s, true)
}

func TestCatalogLinkIncludesEmbeddedVerificationTimes(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	for _, target := range []string{"/api/sample", "/api/analysis/catalog/sample"} {
		if res := request(h, "POST", target); res.Code != 200 {
			t.Fatal(res.Body)
		}
	}
	id := subjectID(t, s, "support-mcp")
	w := s.read()
	analysis := w.analyses["catalog"]
	c := *w.byID[id]
	c.Events = slices.Clone(c.Events)
	e := &c.Events[0]
	e.prior = slices.Clone(e.prior)
	if len(e.prior) == 0 || !hasAssetCase(w, id) {
		t.Fatal("expected a linked compound verification")
	}
	w.byID = maps.Clone(w.byID)
	w.byID[id] = &c
	e.prior[0].KnownAt = analysis.knownAt.Add(time.Nanosecond)
	if hasAssetCase(w, id) {
		t.Fatal("future knowledge in embedded verification")
	}
	e.prior[0].KnownAt = analysis.knownAt
	e.prior[0].At = analysis.at.Add(time.Nanosecond)
	if hasAssetCase(w, id) {
		t.Fatal("future effective evidence in embedded verification")
	}
	e.prior[0].At = analysis.at
	if !hasAssetCase(w, id) {
		t.Fatal("both cutoffs should be inclusive")
	}
}
