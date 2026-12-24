package workbench

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/caseimpact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
)

func startCaseImpact(t *testing.T) (*session, map[string][]byte) {
	t.Helper()
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.close() })
	_, data, err := caseImpactExercise()
	if err != nil {
		t.Fatal(err)
	}
	for _, plan := range s.exercises(s.read()) {
		if plan.ID != "mcp" {
			continue
		}
		res := protectedRequest(s.handler(localHost), "", "POST", "/api/exercises/mcp", exerciseBody(plan))
		if res.Code != 200 {
			t.Fatal(res.Body)
		}
		return s, data
	}
	t.Fatal("missing paired exercise")
	return nil, nil
}

func caseMapping(t *testing.T, raw []byte, edit func(*caseimpact.Input)) []byte {
	t.Helper()
	var in caseimpact.Input
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	edit(&in)
	out, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCaseImpactConcurrentRevision(t *testing.T) {
	s, data := startCaseImpact(t)
	h := s.handler(localHost)
	before := s.read()
	active := before.analysisView("impact")
	write := func(raw []byte) int {
		return submitDependent(h, "impact", active.Revision, active.Dependency, raw).Code
	}
	if write(data["impact"]) != 200 || s.read().head != before.head {
		t.Fatal("identical input created duplicate work")
	}
	wrongScope := bytes.ReplaceAll(data["impact"], []byte("example-enterprise"), []byte("other-enterprise"))
	if write(wrongScope) != 400 || s.read().head != before.head {
		t.Fatal("foreign scope replaced current facts")
	}
	// Both comparisons yield the same deployment report. Their case-level
	// decisions differ and must still compete for the same revision.
	removed := caseMapping(t, data["impact"], func(in *caseimpact.Input) { in.Approvals = []caseimpact.Approval{} })
	revoked := caseMapping(t, data["impact"], func(in *caseimpact.Input) {
		for i := range in.Approvals {
			in.Approvals[i].RevokedAt = in.At.Add(-time.Minute)
			in.Approvals[i].RevocationKnownAt = in.KnownAt
		}
	})
	ready := make(chan struct{})
	ch := make(chan int, 2)
	for _, raw := range [][]byte{removed, revoked} {
		go func() { <-ready; ch <- write(raw) }()
	}
	close(ready)
	statuses := []int{<-ch, <-ch}
	slices.Sort(statuses)
	after := s.read()
	if !slices.Equal(statuses, []int{200, 409}) || after.sequence != before.sequence+1 ||
		!reflect.DeepEqual(before.Cases, after.Cases) || !reflect.DeepEqual(before.Artifacts, after.Artifacts) ||
		!reflect.DeepEqual(active.Report, after.analyses["impact"].report) || !reflect.DeepEqual(before.analyses["delegation"], after.analyses["delegation"]) {
		t.Fatal("concurrent publication lost or changed evidence", statuses)
	}
	for _, c := range before.Cases {
		v := getCase(t, h, c.ID).BusinessImpact
		if v == nil || v.Summary.Linked != 0 || len(v.Links) != 0 || v.Summary.Effects != 0 || v.Summary.Delivered != 0 {
			t.Fatal("withdrew only the native case")
		}
	}
}

func TestCaseImpactAdditionalHistory(t *testing.T) {
	s, data := startCaseImpact(t)
	h := s.handler(localHost)
	before := s.read()
	old := before.analysisView("impact")
	original, err := samples.ReadFile("sample/ingress-discovery.json")
	if err != nil {
		t.Fatal(err)
	}
	file := Artifact{Filename: "history.json", Raw: original}
	if _, err = s.publish([]Artifact{file}, principal{Name: "local", Role: "admin"}, "import"); err != nil {
		t.Fatal(err)
	}
	current := s.read()
	changed := current.analysisView("impact")
	if changed.Dependency == old.Dependency || changed.Revision != old.Revision ||
		submitDependent(h, "impact", old.Revision, old.Dependency, data["impact"]).Code != 409 ||
		s.read().head != current.head {
		t.Fatal("stale dependency accepted after new history")
	}
	for _, c := range before.Cases {
		v := current.caseContext(c.ID)
		if v == nil || c.Kind == "ingress" && (v.Summary.Linked != 0 || v.CaseDigest == before.caseContext(c.ID).CaseDigest) ||
			c.Kind == "supply" && !reflect.DeepEqual(v, before.caseContext(c.ID)) {
			t.Fatal("late history crossed case boundaries", c.Kind)
		}
	}
	if res := submitDependent(h, "impact", changed.Revision, changed.Dependency, data["impact"]); res.Code != 200 {
		t.Fatal(res.Body)
	}
	for _, c := range before.Cases {
		v := s.read().caseContext(c.ID)
		if v == nil || c.Kind == "ingress" && v.Summary.Linked != 0 || c.Kind == "supply" && v.Summary.Linked != 2 {
			t.Fatal("old approval survived recomputation")
		}
	}
}

func TestCaseImpactCatalogReplacement(t *testing.T) {
	s, data := startCaseImpact(t)
	h := s.handler(localHost)
	old := s.read()
	changed := bytes.Replace(data["catalog"], []byte("1.3.0"), []byte("1.3.1"), 1)
	if res := updateAnalysis(h, "catalog", old.analyses["catalog"].digest, changed); res.Code != 200 {
		t.Fatal(res.Body)
	}
	now := s.read()
	if now.analyses["impact"].report != nil || len(now.impactLinks()) != 0 {
		t.Fatal("retained links after catalog replacement")
	}
	for _, c := range now.Cases {
		if v := now.caseContext(c.ID); v == nil || len(v.Links) != 0 {
			t.Fatal("lingering case links")
		}
	}
	if res := submitDependent(h, "impact", "", now.analysisView("impact").Dependency, data["impact"]); res.Code != 200 {
		t.Fatal(res.Body)
	}
	for _, c := range old.Cases {
		v := s.read().caseContext(c.ID)
		if v == nil || c.Kind == "supply" && v.Summary.Linked != 0 || c.Kind == "ingress" && v.Summary.Linked != 2 {
			t.Fatal("version mismatch", c.Kind)
		}
	}
}

func TestCaseImpactUnrelatedSamples(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	if request(h, "POST", "/api/sample").Code != 200 || request(h, "POST", "/api/analysis/catalog/sample").Code != 200 ||
		submitDependent(h, "impact", "", s.read().analysisView("impact").Dependency, impactModule().sample()).Code != 200 {
		t.Fatal("unrelated samples")
	}
	w := s.read()
	if w.analyses["impact"].report.(impact.Report).Summary.Linked != 2 {
		t.Fatal("ordinary standalone sample changed")
	}
	for _, c := range w.Cases {
		v := w.caseContext(c.ID)
		if v != nil && (v.Summary.Linked != 0 || v.Summary.Effects != 0 || v.Summary.Delivered != 0 || len(v.Links) != 0 || c.Kind == "behavior") {
			t.Fatal("crossed unrelated subjects", c.Subject)
		}
	}
}

func TestCaseImpactBundleBoundary(t *testing.T) {
	raw := caseImpactTemplate()
	mod := caseImpactModule()
	var b caseImpactBundle
	if err := json.Unmarshal(raw, &b); err != nil {
		t.Fatal(err)
	}
	b.Reports = append(b.Reports, b.Reports[0])
	repeated, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	projected, err := mod.evaluate(repeated, snapshot{})
	if err != nil || !reflect.DeepEqual(projected.report, projectedCases(t).analyses["impact"].caseImpact.Report) {
		t.Fatal("duplicate artifact changed deterministic result", err)
	}
	other, err := samples.ReadFile("sample/refund-behavior.json")
	if err != nil {
		t.Fatal(err)
	}
	b.Reports = append(b.Reports, other)
	foreign, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	for _, invalid := range [][]byte{foreign, append(bytes.Clone(raw), raw...), bytes.Replace(raw, []byte(`"reports"`), []byte(`"Reports"`), 1),
		bytes.Replace(raw, []byte("synthetic"), []byte("live"), 1)} {
		if _, err := mod.evaluate(invalid, snapshot{}); err == nil {
			t.Fatal("ambiguous or mixed bundle accepted")
		}
	}
}
