package workbench

import (
	"bytes"
	"maps"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/caseimpact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func assertNoShiftImpact(t *testing.T, r *httptest.ResponseRecorder, status int) {
	t.Helper()
	if r.Code != status || strings.Contains(r.Body.String(), "case-publisher") || strings.Contains(r.Body.String(), "ledger-proof") ||
		strings.Contains(r.Body.String(), "configured_only") {
		t.Fatalf("unexpected evidence on denial %d, want %d", r.Code, status)
	}
}

func TestShiftImpactBoundRequestAndWithdrawal(t *testing.T) {
	path, tokens := makePolicy(t)
	s := retainedExercise(t, t.TempDir(), path, "", "")
	h := s.handler(localHost)
	token := tokens["operator"]
	forged := exerciseBody(guidedPlan{Revision: evidence.HashBytes([]byte("different"))})
	assertNoShiftImpact(t, postedCheck(h, token, shiftImpactPath, forged), 409)
	v := driveImpactShift(t, h, token, 7)
	before := s.read().head
	reviewImpact(t, h, token, v)
	body := exerciseBody(guidedPlan{Revision: v.ImpactRevision})
	for _, role := range []string{"reviewer", "viewer"} {
		if readShift(t, h, tokens[role]).ImpactRevision != "" {
			t.Fatal("role offered the comparison", role)
		}
		assertNoShiftImpact(t, postedCheck(h, tokens[role], shiftImpactPath, body), 403)
	}
	assertNoShiftImpact(t, postedCheck(h, "", shiftImpactPath, body), 401)
	assertNoShiftImpact(t, postedCheck(h, tokens["admin"], shiftImpactPath, body), 409)
	assertNoShiftImpact(t, postedCheck(h, token, shiftImpactPath, forged), 409)
	assertNoShiftImpact(t, protectedRequest(h, token, "POST", shiftImpactPath, body), 400)
	for _, grants := range [][]string{{"1", "1"}, {"2"}} {
		req := httptest.NewRequest("POST", "http://"+localHost+shiftImpactPath, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Origin", "http://"+localHost)
		req.Header.Set("X-CatchClaw-Session", "synthetic")
		for _, grant := range grants {
			req.Header.Add("X-CatchClaw-Grant", grant)
		}
		res := httptest.NewRecorder()
		h.ServeHTTP(res, req)
		assertNoShiftImpact(t, res, map[int]int{1: 409, 2: 400}[len(grants)])
	}
	for _, raw := range []string{body[:len(body)-1] + `,"case_id":"T-17"}`, body[:len(body)-1] + "," + body[1:],
		strings.Replace(body, "revision", "Revision", 1), body + body, strings.Repeat(" ", 257) + body, shiftApproval} {
		assertNoShiftImpact(t, postedCheck(h, token, shiftImpactPath, raw), 400)
	}
	assertNoShiftImpact(t, postedCheck(h, token, shiftImpactPath+"?mapping=other", body), 400)
	if before != s.read().head {
		t.Fatal("comparison changed the guided journal")
	}
	policy := leasePolicy(t, path)
	for i, u := range policy.Users {
		if u.Role == "operator" {
			policy.Users[i].Revoked = true
		}
	}
	writeLeasePolicy(t, path, policy)
	assertNoShiftImpact(t, postedCheck(h, token, shiftImpactPath, body), 401)
	admin := tokens["admin"]
	fresh := readShift(t, h, admin)
	reviewImpact(t, h, admin, fresh)
	stale := exerciseBody(guidedPlan{Revision: fresh.ImpactRevision})
	for _, action := range []string{"revoke", "resume"} {
		if res := postedCheck(h, admin, "/api/checks", `{"action":"`+action+`"}`); res.Code != 200 {
			t.Fatal(action, res.Code)
		}
		if readShift(t, h, admin).ImpactRevision != "" {
			t.Fatal("withdrawn view restored", action)
		}
		assertNoShiftImpact(t, postedCheck(h, admin, shiftImpactPath, stale), 409)
	}
}

func TestShiftImpactRejectsImportedHistory(t *testing.T) {
	dir := t.TempDir()
	s := retainedExercise(t, dir, "", "", "")
	h := s.handler(localHost)
	v := driveImpactShift(t, h, "", 4)
	if v.Next != "discovery" {
		t.Fatal("unexpected progress")
	}
	files, err := demoAdvisoryFiles()
	if err != nil {
		t.Fatal(err)
	}
	// Import exactly the same three originals, names, bytes, and order through
	// the ordinary report importer. Their provenance must stay distinct.
	for _, a := range files {
		if r := request(h, "POST", "/api/reports", a); r.Code != 200 {
			t.Fatal("ordinary import", r.Code)
		}
	}
	for i := range 2 {
		if i == 1 {
			if err := s.close(); err != nil {
				t.Fatal(err)
			}
			s = retainedExercise(t, dir, "", "", "")
			h = s.handler(localHost)
		}
		v = readShift(t, h, "")
		if v.State != "complete" || v.Done != 7 || v.ImpactRevision != "" || s.read().shiftOriginals() != nil {
			t.Fatal("import changed ordinary guidance or acquired approval")
		}
		assertNoShiftImpact(t, postedCheck(h, "", shiftImpactPath, exerciseBody(guidedPlan{Revision: s.read().head})), 409)
	}
}

func TestShiftImpactIndependentEvidence(t *testing.T) {
	s := retainedExercise(t, "", "", "", "")
	h := s.handler(localHost)
	v := driveImpactShift(t, h, "", 7)
	w := s.read()
	src := bundledShiftSources()
	active, err := caseImpactSnapshot(w.shiftOriginals(), src.catalog, src.actions)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*caseimpact.Input){
		"missing mapping": func(in *caseimpact.Input) { in.Mapping.Mappings = []impact.Change{} },
		"withdrawn mapping": func(in *caseimpact.Input) {
			old := in.Mapping.Mappings[0]
			in.Mapping.Mappings = append(in.Mapping.Mappings, impact.Change{ID: old.ID, Revision: 2, Action: "unbind", KnownAt: in.KnownAt, EvidenceRef: "shift-withdrawal"})
		},
		"revoked permit": func(in *caseimpact.Input) {
			in.Approvals[0].RevokedAt = in.At.Add(-time.Minute)
			in.Approvals[0].RevocationKnownAt = in.KnownAt
		},
		"same name new actor binding": func(in *caseimpact.Input) { in.Mapping.Mappings[0].Claim.Actor.BindingID = "new-session" },
		"another task":                func(in *caseimpact.Input) { in.Witnesses[0].TaskID = "T-17" },
		"different deployment":        func(in *caseimpact.Input) { in.Witnesses[0].DeploymentID = "mcp-secondary" },
		"different source":            func(in *caseimpact.Input) { in.Witnesses[0].SourceID = "runtime" },
		"late witness":                func(in *caseimpact.Input) { in.Witnesses[0].KnownAt = in.KnownAt.Add(time.Second) },
		"missing gateway witness":     func(in *caseimpact.Input) { in.Witnesses = in.Witnesses[1:] },
		"different effective cutoff":  func(in *caseimpact.Input) { in.At = in.At.Add(time.Second) },
		"different known cutoff":      func(in *caseimpact.Input) { in.KnownAt = in.KnownAt.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := src
			changed.approval = caseMapping(t, src.approval, edit)
			if changed.evaluate(w) != nil {
				t.Fatal("changed synthetic mapping accepted")
			}
			// Independently exercise the native engine as well as the outer
			// source pin. Neither may allow an unchanged two-case result.
			r, err := resolveCaseImpact(changed.approval, active)
			if err == nil && len(r.caseImpact.Report.Cases) == 2 &&
				!slices.ContainsFunc(r.caseImpact.Report.Cases, func(c caseimpact.View) bool { return c.State != "linked" || len(c.Links) != 2 }) {
				t.Fatal("kernel retained the complete projection")
			}
		})
	}
	for _, change := range []func(*shiftSources){
		func(a *shiftSources) { a.actions = nil },
		func(a *shiftSources) {
			a.catalog = bytes.ReplaceAll(a.catalog, []byte("mcp-live"), []byte("mcp-other"))
		},
		func(a *shiftSources) { a.approval = nil },
	} {
		changed := src
		change(&changed)
		if changed.evaluate(w) != nil {
			t.Fatal("source substitution accepted")
		}
	}
	altered := w
	altered.Artifacts = maps.Clone(w.Artifacts)
	a := altered.Artifacts["r1"]
	a.Raw = altered.Artifacts["r2"].Raw
	altered.Artifacts["r1"] = a
	if src.evaluate(altered) != nil {
		t.Fatal("accepted cached digest after original substitution")
	}
	a.digest = altered.Artifacts["r2"].digest
	altered.Artifacts["r1"] = a
	if src.evaluate(altered) != nil {
		t.Fatal("different earlier original accepted")
	}
	if r := request(h, "POST", "/api/reports", w.Artifacts["r1"]); r.Code != 200 {
		t.Fatal("duplicate upload", r.Code)
	}
	if readShift(t, h, "").ImpactRevision != "" {
		t.Fatal("unexpected approval after duplicate upload")
	}
	assertNoShiftImpact(t, postedCheck(h, "", shiftImpactPath, exerciseBody(guidedPlan{Revision: v.ImpactRevision})), 409)
}
