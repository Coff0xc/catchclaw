package workbench

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/caseimpact"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const recheckURL = "/api/exercises/mcp-recheck"

func retainedExercise(t *testing.T, dir, path, token, name string) *session {
	t.Helper()
	s, err := newSession(dir, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.close() })
	if name == "" {
		return s
	}
	h := s.handler(localHost)
	for _, p := range getOverview(t, h, token).Exercises {
		if p.ID == name {
			if res := protectedRequest(h, token, "POST", "/api/exercises/"+name, exerciseBody(p)); res.Code != 200 {
				t.Fatal(res.Code, res.Body)
			}
			return s
		}
	}
	t.Fatal("no scoped exercise", name)
	return nil
}

func coverageFor(t *testing.T, s *session, token string) *caseCoverage {
	t.Helper()
	c := getOverview(t, s.handler(localHost), token).Coverage
	if c == nil {
		t.Fatal("missing current coverage")
	}
	return c
}

func TestCaseCoverageSeparatesSampleActivity(t *testing.T) {
	s := retainedExercise(t, "", "", "", "workspace")
	c := coverageFor(t, s, "")
	if c.Eligible != 13 || c.Separate != 1 || c.Assets == nil || *c.Assets != 6 || c.Business != nil || c.Recheck != "" {
		t.Fatalf("unrelated business claim %+v", c)
	}
	w := s.read()
	w.analyses = nil
	if got := w.caseCoverage(); got.Assets != nil || got.Business != nil || got.Eligible != 13 {
		t.Fatal("unknown catalog treated as zero coverage", got)
	}
	if (snapshot{}).caseCoverage() != nil {
		t.Fatal("empty population")
	}
	if res := protectedRequest(s.handler(localHost), "", "POST", recheckURL, exerciseBody(guidedPlan{Revision: w.triageRevision()})); res.Code != 409 {
		t.Fatal("unrelated sample accepted", res.Code)
	}
	if r := protectedRequest(s.handler(localHost), "", "GET", "/api/cases", ""); bytes.Contains(r.Body.Bytes(), []byte("case_coverage")) {
		t.Fatal("case list contract changed")
	}
}

func TestCaseExerciseRepeatedRecheck(t *testing.T) {
	dir := t.TempDir()
	s := retainedExercise(t, dir, "", "", "mcp")
	initial := s.read()
	c := coverageFor(t, s, "")
	want := &linkedCases{Cases: 2, Calls: 2, Effects: 2, Delivered: 1}
	if c.Eligible != 2 || c.Separate != 0 || c.Assets == nil || *c.Assets != 2 || !reflect.DeepEqual(c.Business, want) || c.Recheck != "" {
		t.Fatalf("initial scope mismatch %+v", c)
	}
	// The first exercise can fall outside the bounded recent audit view.
	for range 260 {
		if err := s.auditRead(principal{Name: "local", Role: "admin"}, "original", "r1"); err != nil {
			t.Fatal(err)
		}
	}
	var prior string
	for range 2 {
		if err := s.close(); err != nil {
			t.Fatal(err)
		}
		s = retainedExercise(t, dir, "", "", "")
		c = coverageFor(t, s, "")
		if !evidence.IsHash(c.Recheck) || c.Recheck == prior || c.Business != nil || c.Assets == nil || *c.Assets != 2 {
			t.Fatal("not restorable or restored without consent", c)
		}
		h := s.handler(localHost)
		prior = c.Recheck
		in := fmt.Sprintf(`{"revision":%q}`, prior)
		before := s.read()
		for _, raw := range []string{"{}", in[:len(in)-1] + `,"mapping":{}}`} {
			if r := protectedRequest(h, "", "POST", recheckURL, raw); r.Code != 400 || s.read().head != before.head {
				t.Fatal("caller overrode the mapping")
			}
		}
		out := make(chan int, 6)
		var group sync.WaitGroup
		for range cap(out) {
			group.Go(func() { out <- protectedRequest(h, "", "POST", recheckURL, in).Code })
		}
		group.Wait()
		close(out)
		wins := 0
		for code := range out {
			switch code {
			case 200:
				wins++
			case 409:
			default:
				t.Fatal(code)
			}
		}
		after := s.read()
		got := coverageFor(t, s, "")
		if wins != 1 || got.Recheck != "" || !reflect.DeepEqual(got.Business, want) ||
			after.sequence != before.sequence+1 || !reflect.DeepEqual(initial.summaries, after.summaries) ||
			!reflect.DeepEqual(initial.Artifacts, after.Artifacts) || initial.analyses["impact"].digest != after.analyses["impact"].digest {
			t.Fatalf("incorrect publication %d %+v", wins, got)
		}
		if err := s.db.View(func(tx *bolt.Tx) error {
			if tx.Bucket(analysisBucket).Get([]byte("impact")) != nil || tx.Bucket(analysisBucket).Stats().KeyN != 2 {
				t.Fatal("stored temporary input")
			}
			return tx.Bucket(journal).ForEach(func(_, v []byte) error {
				for _, text := range []string{"incident-review-board", "observed-ingress-", "permitted-ingress"} {
					if bytes.Contains(v, []byte(text)) {
						return fmt.Errorf("journal contains %q", text)
					}
				}
				return nil
			})
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCaseExerciseRejectsStaleSourceAndRevocation(t *testing.T) {
	path, tokens := makePolicy(t)
	dir := t.TempDir()
	op := tokens["operator"]
	s := retainedExercise(t, dir, path, op, "mcp")
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s = retainedExercise(t, dir, path, "", "")
	h := s.handler(localHost)
	rev := coverageFor(t, s, op).Recheck
	in := fmt.Sprintf(`{"revision":%q}`, rev)
	for _, role := range []string{"viewer", "reviewer"} {
		c := coverageFor(t, s, tokens[role])
		if c.Recheck != "" || protectedRequest(h, tokens[role], "POST", recheckURL, in).Code != 403 {
			t.Fatal("unauthorized recheck", role)
		}
	}
	if err := s.auditRead(leasedActor(t, s, tokens["admin"]), "original", "r1"); err != nil {
		t.Fatal(err)
	}
	if res := protectedRequest(h, op, "POST", recheckURL, in); res.Code != 409 {
		t.Fatal("stale recheck accepted", res.Code)
	}
	before := s.read()
	src, current := s.recheckSource(before)
	if current == "" || current == rev || len(src.raw) == 0 {
		t.Fatal("current approval unavailable")
	}
	for _, change := range []func(*snapshot){
		func(w *snapshot) { w.caseExercise.pin = evidence.HashBytes([]byte("different template")) },
		func(w *snapshot) { w.caseExercise.pin = ""; w.caseExercise.started = false },
		func(w *snapshot) { w.Artifacts = maps.Clone(w.Artifacts); w.Artifacts["r1"] = w.Artifacts["r2"] },
		func(w *snapshot) { w.Artifacts = maps.Clone(w.Artifacts); w.Artifacts["r5"] = w.Artifacts["r2"] },
		func(w *snapshot) {
			a := w.analyses["catalog"]
			a.raw = append(slices.Clone(a.raw), ' ')
			w.analyses = maps.Clone(w.analyses)
			w.analyses["catalog"] = a
		},
		func(w *snapshot) {
			a := w.analyses["delegation"]
			a.scope.TenantID = "another"
			w.analyses = maps.Clone(w.analyses)
			w.analyses["delegation"] = a
		},
	} {
		w := before
		change(&w)
		if _, v := s.recheckSource(w); v != "" {
			t.Fatal("offered an invalid mapping")
		}
	}
	p := leasedActor(t, s, op)
	policy := leasePolicy(t, path)
	for i := range policy.Users {
		if policy.Users[i].Role == "operator" {
			policy.Users[i].Revoked = true
		}
	}
	writeLeasePolicy(t, path, policy)
	req := httptest.NewRequest(http.MethodPost, recheckURL, nil)
	entry := analysisChange(p, "impact", analysis{})
	entry.GuidedMapping = evidence.HashBytes(src.raw)
	if s.publishCaseExercise(req, p, current, before, entry) || s.read().head != before.head {
		t.Fatal("revocation before publication ignored")
	}
	res := protectedRequest(h, op, "POST", recheckURL, fmt.Sprintf(`{"revision":%q}`, current))
	if res.Code != 401 || len(s.read().impactLinks()) != 0 {
		t.Fatal("recheck after withdrawal", res.Code)
	}
}

func TestCaseExerciseNeverReinstatesSupersededApproval(t *testing.T) {
	dir := t.TempDir()
	s := retainedExercise(t, dir, "", "", "mcp")
	_, in, err := caseImpactExercise()
	if err != nil {
		t.Fatal(err)
	}
	revoked := caseMapping(t, in["impact"], func(v *caseimpact.Input) {
		for i := range v.Approvals {
			v.Approvals[i].RevokedAt = v.At.Add(-time.Minute)
			v.Approvals[i].RevocationKnownAt = v.KnownAt
		}
	})
	v := s.read().analysisView("impact")
	res := submitDependent(s.handler(localHost), "impact", v.Revision, v.Dependency, revoked)
	if res.Code != 200 || s.read().caseCoverage().Business != nil {
		t.Fatal("revocation was not reflected", res.Code)
	}
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	s = retainedExercise(t, dir, "", "", "")
	got := coverageFor(t, s, "")
	if got.Business != nil || got.Recheck != "" {
		t.Fatal("restart bypassed a revoked mapping", got)
	}
	var encoded bytes.Buffer
	if err := json.NewEncoder(&encoded).Encode(got); err != nil || strings.Contains(encoded.String(), "calls") {
		t.Fatal("unknown effects turned into zero activity")
	}
}
