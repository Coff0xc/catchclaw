package workbench

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"

	bolt "go.etcd.io/bbolt"
)

func exerciseBody(plan guidedPlan) string {
	return fmt.Sprintf(`{"revision":%q}`, plan.Revision)
}

func TestGuidedInvestigationAtomicRestart(t *testing.T) {
	for _, profile := range []string{"workspace", "deployment", "budget", "mcp"} {
		t.Run(profile, func(t *testing.T) {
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
			before := s.read()
			views := getOverview(t, h, "").Exercises
			if len(views) != 4 || len(views[0].Modules) != len(modules) || views[0].Scopes != 2 {
				t.Fatal("missing profiles", views)
			}
			index := slices.IndexFunc(views, func(v guidedPlan) bool { return v.ID == profile })
			plan := views[index]
			if plan.Skipped != 0 || len(plan.Modules) == 0 || plan.Revision != before.triageRevision() || s.read().head != before.head {
				t.Fatal("exercise planning mutated state")
			}
			path := "/api/exercises/" + profile
			res := protectedRequest(h, "", "POST", path, exerciseBody(plan))
			var parsed guidedPlan
			if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &parsed) != nil || !reflect.DeepEqual(parsed, plan) || strings.Contains(res.Body.String(), "DEMO_PRIVATE") {
				t.Fatal(res.Code, res.Body)
			}
			w := s.read()
			if len(w.analyses) != len(plan.Modules) || w.sequence != uint64(1+len(plan.Modules)) || len(getOverview(t, h, "").Exercises) != 0 {
				t.Fatal("partial commit")
			}
			if res = protectedRequest(h, "", "POST", path, exerciseBody(plan)); res.Code != 409 || s.read().head != w.head {
				t.Fatal("duplicate sample overwrote records")
			}
			switch profile {
			case "workspace":
				if len(w.Cases) != 14 || len(w.Artifacts) != 10 || len(w.linkAssets()) != 6 || len(w.impactLinks()) != 0 || w.usageDeployment() != "" {
					t.Fatal("unrelated samples joined", len(w.Cases), len(w.Artifacts), len(w.linkAssets()))
				}
				for _, n := range w.notices(principal{Name: "local", Role: "admin"}) {
					if !n.Latest || n.Revision != 1 || !n.Unread {
						t.Fatal("changed personal state")
					}
				}
			case "mcp":
				if len(w.Cases) != 2 || len(w.impactLinks()) != 2 || len(w.analyses) != 3 {
					t.Fatal("missing paired inputs")
				}
			case "deployment":
				if len(w.Cases) != 0 || len(w.impactLinks()) != 2 || len(w.analyses) != 3 {
					t.Fatal("missing active pairs")
				}
			case "budget":
				if len(w.Cases) != 0 || w.usageDeployment() != "router-live" || len(w.analyses) != 2 {
					t.Fatal("wrong budget pair")
				}
			}
			if err = s.close(); err != nil {
				t.Fatal(err)
			}
			s, err = newSession(dir, "")
			if err != nil {
				t.Fatal(err)
			}
			current := s.read()
			if current.head != w.head || !reflect.DeepEqual(w.summaries, current.summaries) ||
				len(current.analyses)+len(plan.Temporary) != len(w.analyses) || len(current.impactLinks()) > 0 {
				t.Fatal("bad recovery")
			}
			for _, name := range plan.Modules {
				view, ok := current.analyses[name]
				if ok == modules[name].transient || ok && view.digest != w.analyses[name].digest {
					t.Fatal("wrong durability", name)
				}
			}
			if got := getOverview(t, s.handler(localHost), "").MissingTemporary; !slices.Equal(got, plan.Temporary) {
				t.Fatal("temporary results must be disclosed after restart", got, plan.Temporary)
			}
			if len(s.exercises(current)) != 0 {
				t.Fatal("offered replacement after restart")
			}
		})
	}
}

func TestGuidedInvestigationFailClosed(t *testing.T) {
	if _, err := orderExercise(map[string][]byte{"unknown": []byte("{}")}); err == nil {
		t.Fatal("unknown module")
	}
	if _, err := orderExercise(map[string][]byte{"impact": modules["impact"].sample()}); err == nil {
		t.Fatal("missing dependencies")
	}
	if _, err := orderExercise(map[string][]byte{"usage": []byte("{}")}); err == nil {
		t.Fatal("missing scope")
	}
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	w := s.read()
	menu := s.exercises(w)
	if len(menu) != 4 {
		t.Fatal("invalid exercises")
	}
	plan := menu[0]
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.prepareExercise(ctx, w, plan); err == nil {
		t.Fatal("cancellation")
	}
	for _, edit := range []func(*guidedPlan){
		func(p *guidedPlan) { p.inputs[len(p.inputs)-1].raw = []byte("{}") },
		func(p *guidedPlan) { p.inputs[0].scope.Region = "unrelated" },
		func(p *guidedPlan) { p.inputs[0].name = "no-such-module" },
		func(p *guidedPlan) { p.inputs = append(p.inputs, p.inputs[0]) },
		func(p *guidedPlan) { p.Revision = "stale" },
	} {
		bad := plan
		bad.inputs = slices.Clone(plan.inputs)
		edit(&bad)
		if _, err := s.prepareExercise(t.Context(), w, bad); err == nil || s.read().head != w.head {
			t.Fatal("invalid input accepted")
		}
	}
	for _, data := range []string{"", "{}", `{"revision":true}`, `{"file":"untrusted.json"}`, strings.Repeat("x", 257)} {
		if v := protectedRequest(h, "", "POST", "/api/exercises/workspace", data); v.Code != 400 {
			t.Fatal(v.Code)
		}
	}
	if v := protectedRequest(h, "", "POST", "/api/exercises/other", exerciseBody(plan)); v.Code != 404 {
		t.Fatal("unknown profile")
	}
	if v := protectedRequest(Workspace{}.Handler(localHost), "", "POST", "/api/exercises/workspace", exerciseBody(plan)); v.Code != 404 {
		t.Fatal("manifest changed")
	}
	if v := request(h, "POST", "/api/analysis/catalog/sample"); v.Code != 200 {
		t.Fatal(v.Code)
	}
	if v := protectedRequest(h, "", "POST", "/api/exercises/workspace", exerciseBody(plan)); v.Code != 409 || len(s.read().Cases) != 0 {
		t.Fatal("overwrote input")
	}
}

func TestGuidedInvestigationScopeLeaseAndRollback(t *testing.T) {
	path, tokens := makePolicy(t)
	s, err := newSession(t.TempDir(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	plans := getOverview(t, h, tokens["operator"]).Exercises
	if len(plans) != 4 || plans[0].Skipped == 0 || plans[0].Scopes != 1 || slices.Contains(plans[0].Modules, "crm") {
		t.Fatal("foreign scope shown")
	}
	if len(getOverview(t, h, tokens["viewer"]).Exercises) > 0 {
		t.Fatal("viewer was offered loading")
	}
	body := exerciseBody(plans[0])
	const route = "/api/exercises/workspace"
	for _, role := range []string{"viewer", "reviewer"} {
		if v := protectedRequest(h, tokens[role], "POST", route, body); v.Code != 403 {
			t.Fatal(role, v.Code)
		}
	}
	p := leasedActor(t, s, tokens["operator"])
	w := s.read()
	plan := s.exercises(w)[0]
	next, err := s.prepareExercise(t.Context(), w, plan)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	// The cancellation is observed after staging the first report journal row.
	if s.publishExercise(ctx, plan, next, p) == nil || !s.read().fresh() {
		t.Fatal("partial publication")
	}
	assertEmpty := func() {
		t.Helper()
		if err := s.db.View(func(tx *bolt.Tx) error {
			if tx.Bucket(originals).Stats().KeyN != 0 || tx.Bucket(journal).Stats().KeyN != 0 || tx.Bucket(analysisBucket) != nil {
				t.Fatal("staged effects escaped")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	assertEmpty()
	old := leasePolicy(t, path)
	changed := leasePolicy(t, path)
	for i, u := range changed.Users {
		if u.Role == "operator" {
			changed.Users[i].Revoked = true
		}
	}
	writeLeasePolicy(t, path, changed)
	if s.publishExercise(t.Context(), plan, next, p) == nil || s.read().head != w.head {
		t.Fatal("expired lease published")
	}
	assertEmpty()
	writeLeasePolicy(t, path, old)
	if v := protectedRequest(h, tokens["operator"], "POST", route, body); v.Code != 200 {
		t.Fatal(v.Body)
	}
	after := s.read()
	if len(after.Cases) != 13 || !s.inScope(after) {
		t.Fatal("unexpected scoped cases", len(after.Cases))
	}
	for _, row := range after.analyses {
		if row.scope != s.access.scope {
			t.Fatal("foreign analysis")
		}
	}
}

func TestGuidedInvestigationOneWinner(t *testing.T) {
	s, err := newSession("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	plan := s.exercises(s.read())[1]
	results := make(chan int, 4)
	var wg sync.WaitGroup
	for range cap(results) {
		wg.Go(func() {
			results <- protectedRequest(h, "", "POST", "/api/exercises/deployment", exerciseBody(plan)).Code
		})
	}
	wg.Wait()
	close(results)
	successes := 0
	for status := range results {
		switch status {
		case 200:
			successes++
		case 409:
		default:
			t.Fatal("unexpected response", status)
		}
	}
	if successes != 1 || len(s.read().analyses) != 3 || len(s.read().impactLinks()) != 2 {
		t.Fatal("wrong number of publications")
	}
}
