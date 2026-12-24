package workbench

import (
	"net/http/httptest"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/regression"
)

func TestRegressionOfflineAndWorkbench(t *testing.T) {
	scenarios := []string{"default", "retry", "incomplete", "conflict", "missing-score", "new-model", "new-policy", "low-sample", "revoked", "unreviewed", "scorer-drift", "sampling-drift", "review-disagreement", "replay", "replay-change"}
	checkOfflineModule(t, "regression", regression.Evaluate, scenarios, 3, 1, func(scenario string, r regression.Report) {
		switch scenario {
		case "replay":
			if r.Replay.Matched != 6 || r.Replay.Changed != 0 {
				t.Fatal("missing comparisons")
			}
		case "replay-change":
			if r.Replay.Changed != 1 || r.Packable {
				t.Fatal("unverified replay")
			}
		case "low-sample":
			if r.Summary.UnknownLanguages != 3 {
				t.Fatal("small strata")
			}
		case "revoked":
			if r.State != "blocked" || len(r.Fixtures) > 0 {
				t.Fatal("expired grant")
			}
		}
	})
}

func TestRegressionPackBoundToAuthorizedRevision(t *testing.T) {
	policy, tokens := makePolicy(t)
	dir := t.TempDir()
	s, err := newSession(dir, policy)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	h := s.handler(localHost)
	const path = "/api/analysis/regression"
	get := func(role, digest string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "http://"+localHost+path+"/pack", nil)
		req.Header.Set("X-CatchClaw-Revision", digest)
		req.Header.Set("Authorization", "Bearer "+tokens[role])
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		return out
	}
	if get("operator", "").Code != 409 {
		t.Fatal("exported an empty input")
	}
	if v := protectedRequest(h, tokens["operator"], "POST", path+"/sample", ""); v.Code != 200 {
		t.Fatal(v.Code)
	}
	w := s.read()
	digest := w.analyses["regression"].digest
	if get("viewer", digest).Code != 403 || get("operator", "").Code != 409 || get("operator", "stale").Code != 409 || w.head != s.read().head {
		t.Fatal("stale or forbidden export")
	}
	p := leasedActor(t, s, tokens["reviewer"])
	out := get("reviewer", digest)
	if out.Code != 200 || out.Header().Get("Cache-Control") != "no-store" || out.Header().Get("Content-Disposition") == "" {
		t.Fatal(out.Code)
	}
	replay, err := regression.Evaluate(out.Body.Bytes())
	if err != nil || replay.Replay.Matched != 6 || replay.Replay.Changed != 0 {
		t.Fatal(err)
	}
	log := s.read().audit
	if len(log) != 2 || log[1].Action != "regression_pack" || log[1].Target != digest || log[1].Role != "reviewer" {
		t.Fatal("missing receipt")
	}
	newer, err := regression.Scenario("revoked")
	if err != nil {
		t.Fatal(err)
	}
	mod := modules["regression"]
	result, err := mod.evaluate(newer, w)
	if err != nil || result.bindInput(mod, newer) != nil {
		t.Fatal(err)
	}
	if _, err = s.saveAnalysis("regression", mod, w, result, leasedActor(t, s, tokens["operator"])); err != nil {
		t.Fatal(err)
	}
	updated := s.read()
	if get("reviewer", result.digest).Code != 422 || get("operator", digest).Code != 409 || s.recordRegressionPack(p, digest) || updated.head != s.read().head {
		t.Fatal("revocation ignored")
	}
	old := leasePolicy(t, policy)
	for i, u := range old.Users {
		if u.Role == "reviewer" {
			old.Users[i].Revoked = true
		}
	}
	writeLeasePolicy(t, policy, old)
	if s.recordRegressionPack(p, result.digest) || s.read().head != updated.head {
		t.Fatal("grant changed before journal")
	}
}
