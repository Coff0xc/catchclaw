package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ledger"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/review"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

func TestRiskVerifiesClosesAndReopensCRMCase(t *testing.T) {
	fixture := filepath.Join("..", "..", "..", "examples", "enterprise", "crm")
	work := t.TempDir()
	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(fixture, path))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	write := func(name string, raw []byte) string {
		t.Helper()
		path := filepath.Join(work, name)
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	run := func(args ...string) []byte {
		t.Helper()
		var out, diagnostics bytes.Buffer
		if err := runRisk(args, &out, &diagnostics); err != nil {
			t.Fatalf("risk %v: %v (%s)", args, err, diagnostics.String())
		}
		return out.Bytes()
	}
	if err := os.Mkdir(filepath.Join(work, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	policy := write("policy.json", read("import-policy.json"))
	scope := []string{"--policy", policy, "--region", "eu-demo", "--environment", "prod-sim", "--connector", "crm-shared"}
	var runRefs []string
	load := func(source, path string) {
		t.Helper()
		data := run("import", "--policy", policy, "--region", "eu-demo", "--source", source, "--input", filepath.Join(fixture, path))
		var imported struct {
			RunRef string `json:"run_id"`
		}
		if err := json.Unmarshal(data, &imported); err != nil || imported.RunRef == "" {
			t.Fatalf("invalid import receipt: %s (%v)", data, err)
		}
		runRefs = append(runRefs, imported.RunRef)
	}
	getCase := func() risk.Case {
		t.Helper()
		var state ledger.State
		if err := json.Unmarshal(run(append([]string{"show"}, scope...)...), &state); err != nil || len(state.Cases) != 1 {
			t.Fatalf("expected one case: %+v (%v)", state, err)
		}
		return state.Cases[0]
	}
	load("directory", "directory.json")
	load("approved-tasks", "tasks.json")
	load("effective-permissions", "permissions.json")
	const baseline = "2026-12-20T10:03:00Z"
	run(append([]string{"assess", "--at", baseline, "--record"}, scope...)...)
	caseID := getCase().ID
	planBytes := run(append([]string{"plan", "--at", baseline, "--case", caseID, "--template", filepath.Join(fixture, "binding-template.json")}, scope...)...)
	planPath := write("plan.json", planBytes)
	var plan remediation.Plan
	if err := json.Unmarshal(planBytes, &plan); err != nil {
		t.Fatal(err)
	}
	changeBytes := bytes.ReplaceAll(read("verification/change-receipt.json"), []byte("bind-to-your-plan"), []byte(plan.ID))
	changePath := write("change.json", changeBytes)
	args := func(at, path string, closeCase bool) []string {
		result := append([]string{"verify", "--at", at, "--plan", planPath, "--change", path}, scope...)
		if closeCase {
			result = append(result, "--close")
		}
		return result
	}
	verify := func(at, path string, closeCase bool) verification.Record {
		t.Helper()
		raw := run(args(at, path, closeCase)...)
		validateRiskSchema(t, "verification-record-v1.schema.json", raw)
		var result verification.Record
		if err := json.Unmarshal(raw, &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	if r := verify("2026-12-20T10:04:05Z", changePath, true); r.Decision != "needs_evidence" || getCase().State != "pending_verification" {
		t.Fatalf("a stale permissions snapshot advanced the case: %+v", r)
	}
	load("directory", "verification/directory-readback.json")
	load("approved-tasks", "verification/task-readback.json")
	load("effective-permissions", "verification/permission-readback.json")
	load("tool-calls", "verification/tool-probes.json")
	load("approvals", "verification/approval-probes.json")
	const cutoff = "2026-12-20T10:09:00Z"
	if r := verify(cutoff, changePath, true); r.Decision != "needs_evidence" || getCase().State != "pending_verification" ||
		!slices.ContainsFunc(r.Probes, func(p verification.ProbeCheck) bool { return p.Reason == "probe_business_outcome_missing" }) {
		t.Fatalf("a missing business ledger advanced the case: %+v", r)
	}
	load("business-outcomes", "verification/business-probes.json")
	wrongVersion := write("wrong-version.json", bytes.ReplaceAll(changeBytes, []byte(`"r18"`), []byte(`"r99"`)))
	if r := verify(cutoff, wrongVersion, true); r.Decision != "needs_evidence" || r.Readback[0].Reason != "effective_revision_mismatch" {
		t.Fatalf("a mismatched effective version advanced the case: %+v", r)
	}
	recommended := verify(cutoff, changePath, false)
	if recommended.Decision != "ready_to_close" || getCase().State != "pending_verification" || len(recommended.Probes) != 12 || len(recommended.Readback) != 3 {
		t.Fatalf("case recommendation has incomplete coverage or changed the case directly: %+v", recommended)
	}
	for _, p := range recommended.Probes {
		if p.State != "passed" || len(p.Evidence) < 2 {
			t.Fatalf("missing positive or negative probe evidence: %+v", p)
		}
	}
	selfReview := write("self-review.json", bytes.ReplaceAll(read("import-policy.json"), []byte("reviewer:crm-independent"), []byte("executor:crm-change")))
	selfArgs := args(cutoff, changePath, true)
	selfArgs[slices.Index(selfArgs, "--policy")+1] = selfReview
	var diagnostics, out bytes.Buffer
	err := runRisk(selfArgs, &out, &diagnostics)
	if err == nil || !strings.Contains(err.Error(), "distinct authorized reviewer") || getCase().State != "pending_verification" {
		t.Fatalf("the executor could close the case: %v", err)
	}
	closed := verify(cutoff, changePath, true)
	closedCase := getCase()
	if closed.ID != recommended.ID || closedCase.State != "verified_closed" || closedCase.RoundNumber() != 1 {
		t.Fatalf("authorized closure did not match the recommendation: %+v", closedCase)
	}
	if r := verify(cutoff, changePath, true); r.ID != closed.ID || getCase().Revision != closedCase.Revision {
		t.Fatal("repeating verification rewrote a closed case")
	}
	disclosure, err := json.Marshal(review.Disclosure{Schema: review.DisclosureSchema, Scope: closed.Scope,
		AuthorizationRef: "synthetic:crm-review", RecipientRef: "reviewer:crm-independent", RunRefs: runRefs, RetainUntil: time.Now().Add(time.Hour).UTC()})
	if err != nil {
		t.Fatal(err)
	}
	bundle := filepath.Join(work, "review.zip")
	packArgs := []string{"review", "pack", "--at", cutoff, "--plan", planPath, "--change", changePath,
		"--disclosure", write("disclosure.json", disclosure), "--out", bundle}
	run(append(packArgs, scope...)...)
	replayArgs := []string{"review", "replay", "--bundle", bundle, "--policy", policy, "--require-match"}
	firstReplay := run(replayArgs...)
	var replayed reviewReplayResult
	if err := json.Unmarshal(firstReplay, &replayed); err != nil || replayed.State != "matched" || !replayed.BuildMatch || len(replayed.MissingMembers) != 0 {
		t.Fatalf("offline review did not match: %s (%v)", firstReplay, err)
	}
	var computed verification.Record
	if err := json.Unmarshal(replayed.Computed, &computed); err != nil || computed.ID != closed.ID || len(computed.Probes) != 12 {
		t.Fatalf("offline review differs from case: %+v (%v)", computed, err)
	}
	if replay := run(replayArgs...); !bytes.Equal(firstReplay, replay) || getCase().Revision != closedCase.Revision {
		t.Fatal("offline review changed the result or the source ledger")
	}
	stale := strings.NewReplacer("permissions-drift-r19", "permissions-stale-r19", `"r19"`, `"r18-replayed"`, "10:11:00Z", "10:10:00Z",
		"10:11:30Z", "10:10:30Z", "10:11:10Z", "10:04:19Z").Replace(string(read("verification/permission-drift.json")))
	stalePath := write("late-export-old-observations.json", []byte(stale))
	run("import", "--policy", policy, "--region", "eu-demo", "--source", "effective-permissions", "--input", stalePath)
	run(append([]string{"assess", "--at", "2026-12-20T10:10:45Z", "--record"}, scope...)...)
	if getCase().State != "verified_closed" {
		t.Fatal("old observations in a later export reopened the case")
	}
	delayed := bytes.ReplaceAll(read("verification/permission-drift.json"), []byte("10:11:10Z"), []byte("10:08:40Z"))
	delayedPath := write("late-export-new-observations.json", delayed)
	run("import", "--policy", policy, "--region", "eu-demo", "--source", "effective-permissions", "--input", delayedPath)
	run(append([]string{"assess", "--at", "2026-12-20T10:12:00Z", "--record"}, scope...)...)
	reopened := getCase()
	if reopened.State != "open" || reopened.ID != caseID || reopened.RoundNumber() != 2 || reopened.Verification != nil ||
		len(reopened.Affected) != 1 || reopened.Affected[0].DeploymentID != "analytics-01" {
		t.Fatalf("the original case did not reopen with the new findings: %+v", reopened)
	}
	var history []ledger.CaseEvent
	if err := json.Unmarshal(run(append([]string{"show", "--history", caseID}, scope...)...), &history); err != nil {
		t.Fatal(err)
	}
	retained := slices.IndexFunc(history, func(e ledger.CaseEvent) bool { return e.Reason == "verified_closed" })
	if retained < 0 || history[retained].Verification == nil || history[retained].Verification.ID != closed.ID ||
		len(history[retained].Verification.Probes) != 12 || history[len(history)-1].Reason != "reopened" {
		t.Fatalf("the reopened case lost its previous verification: %+v", history)
	}
	err = runRisk(args("2026-12-20T10:12:00Z", changePath, true), &out, &diagnostics)
	if err == nil || !strings.Contains(err.Error(), "current case round") {
		t.Fatalf("a plan from a previous round was accepted: %v", err)
	}
}
