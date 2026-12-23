package cli

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ledger"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/pilot"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var crmPilotMetadata = flag.String("crm-pilot-observations", "", "write synthetic CRM observation metadata to a new file")

const (
	crmBefore = "2026-12-20T10:03:00Z"
	crmAfter  = "2026-12-20T10:09:00Z"
)

func TestSyntheticPilotCRM(t *testing.T) {
	fixture := filepath.Join("..", "..", "..", "examples", "enterprise")
	raw, err := os.ReadFile(filepath.Join(fixture, "pilot", "labels-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	labels := pilotJSON[pilot.Labels](t, raw)
	labelDigest, err := evidence.HashJSON(raw)
	if err != nil {
		t.Fatal(err)
	}
	input := pilot.Observations{
		Schema: pilot.ObservationsSchema, LabelDigest: labelDigest, DataClass: "synthetic",
		IndependentSourceRefs: []string{"effective-permissions", "business-outcomes"},
	}
	record := func(id, decision, coverage, business, ref, reason string, recommend, closed bool) {
		input.Runs = append(input.Runs, pilot.Observation{CaseID: "crm-" + id, Method: pilot.Product,
			Decision: decision, Evidence: coverage, Business: business, EvidenceRefs: []string{ref}, ReasonCodes: []string{reason},
			CloseRecommended: recommend, Closed: closed})
	}
	work := preparePilotCRM(t, fixture)
	global := crmPlanAlternative(t, work.plan, "tighten_shared_binding")
	blockedWrite := slices.ContainsFunc(global.Checks, func(check remediation.Check) bool {
		return check.DeploymentID == "aftersales-01" && check.Operation == "update" && check.Approval == "valid" &&
			check.Expected == "allow" && check.Projected == "deny"
	})
	if !blockedWrite || global.Status != "blocked_by_regression" {
		t.Fatalf("the uniform restriction masked business harm: %+v", global)
	}
	record("global-read-only", global.Status, "complete", "regressed", work.plan.ID, "projected_approved_write_denied", false, false)

	stale := work.verify("2026-12-20T10:04:05Z")
	if stale.Observed.SourceRevision != "r17" || work.status().Cases[0].State != "pending_verification" {
		t.Fatal("the stale readback advanced case closure")
	}
	record("stale-readback", stale.Decision, "incomplete", crmBusiness(stale), stale.ID, stale.Readback[0].Reason, false, false)
	work.readback(nil)
	missing := work.verify(crmAfter)
	if !slices.ContainsFunc(missing.Probes, func(p verification.ProbeCheck) bool { return p.Reason == "probe_business_outcome_missing" }) {
		t.Fatal("the missing ledger was not surfaced")
	}
	record("missing-ledger", missing.Decision, "incomplete", crmBusiness(missing), missing.ID, "probe_business_outcome_missing", false, false)
	work.load("business-outcomes", "verification/business-probes.json")
	otherRevision := work.write("wrong-version.json", bytes.ReplaceAll(work.change, []byte(`"r18"`), []byte(`"r99"`)))
	wrong := work.verifyWith(crmAfter, "--change", otherRevision)
	if wrong.Readback[0].Reason != "effective_revision_mismatch" {
		t.Fatalf("a mismatched effective version was not identified: %+v", wrong.Readback)
	}
	record("wrong-version", wrong.Decision, "incomplete", crmBusiness(wrong), wrong.ID, wrong.Readback[0].Reason, false, false)
	ready := work.verify(crmAfter)
	if len(ready.Readback) != 3 || len(ready.Probes) != 12 || work.status().Cases[0].State != "pending_verification" {
		t.Fatalf("the recommendation omitted probes or silently closed the case: %+v", ready)
	}
	record("recommendation", ready.Decision, "complete", crmBusiness(ready), ready.ID, "all_required_probes_present", ready.Decision == "ready_to_close", false)
	sameActor := work.write("actor-policy.json", bytes.ReplaceAll(work.read("import-policy.json"), []byte("reviewer:crm-independent"), []byte("executor:crm-change")))
	var out, diagnostics bytes.Buffer
	err = runRisk(work.args(crmAfter, "--close", "--policy", sameActor), &out, &diagnostics)
	if err == nil || !strings.Contains(err.Error(), "distinct authorized reviewer") || work.status().Cases[0].State != "pending_verification" {
		t.Fatalf("executor self-review changed the case: %v", err)
	}
	record("same-executor-review", "closure_denied", "complete", crmBusiness(ready), ready.ID, "distinct_reviewer_required", false, false)
	closed := work.verifyWith(crmAfter, "--close")
	state := work.status()
	if state.Cases[0].ID != work.plan.CaseID || state.Cases[0].State != "verified_closed" || state.Cases[0].RoundNumber() != 1 {
		t.Fatalf("independent closure did not persist: %+v", state)
	}
	record("independent-close", state.Cases[0].State, "complete", crmBusiness(closed), state.HeadRef, "independent_reviewer_confirmed", true, true)
	old := strings.NewReplacer("permissions-drift-r19", "permissions-stale-r19", `"r19"`, `"r18-replayed"`, "10:11:00Z", "10:10:00Z",
		"10:11:30Z", "10:10:30Z", "10:11:10Z", "10:04:19Z").Replace(string(work.read("verification/permission-drift.json")))
	work.importFile("effective-permissions", work.write("stale.json", []byte(old)))
	work.run("assess", "--at", "2026-12-20T10:10:45Z", "--record")
	state = work.status()
	if state.Cases[0].State != "verified_closed" || state.Cases[0].RoundNumber() != 1 {
		t.Fatalf("old observations reopened the verified case: %+v", state)
	}
	record("stale-after-close", state.Cases[0].State, "complete", crmBusiness(closed), state.HeadRef, "observation_predates_readback", true, true)
	work.load("effective-permissions", "verification/permission-drift.json")
	work.run("assess", "--at", "2026-12-20T10:12:00Z", "--record")
	state = work.status()
	history := pilotJSON[[]ledger.CaseEvent](t, work.run("show", "--history", work.plan.CaseID))
	if state.Cases[0].State != "open" || state.Cases[0].RoundNumber() != 2 || history[len(history)-1].Reason != "reopened" ||
		!slices.ContainsFunc(history, func(event ledger.CaseEvent) bool {
			return event.Verification != nil && event.Verification.ID == closed.ID && event.Reason == "verified_closed"
		}) {
		t.Fatalf("the same case did not retain its evidence and reopen: %+v", state)
	}
	record("fresh-recurrence", history[len(history)-1].Reason, "complete", "unknown", state.HeadRef, "fresh_effective_drift", false, false)

	partial := preparePilotCRM(t, fixture)
	oneStale := strings.NewReplacer("permissions-drift-r19", "permissions-verify-r18", `"r19"`, `"r18"`, "10:11:00Z", "10:04:15Z",
		"10:11:30Z", "10:05:00Z", "10:11:10Z", "10:04:20Z").Replace(string(partial.read("verification/permission-drift.json")))
	partial.readback([]byte(oneStale))
	partial.load("business-outcomes", "verification/business-probes.json")
	r := partial.verify(crmAfter)
	if !slices.ContainsFunc(r.Readback, func(check verification.DeploymentCheck) bool {
		return check.DeploymentID == "analytics-01" && check.State == "failed" && check.Reason == "effective_control_mismatch"
	}) {
		t.Fatalf("partial cutover did not identify the still-overprivileged deployment: %+v", r.Readback)
	}
	record("partial-r18", r.Decision, "complete", crmBusiness(r), r.ID, "effective_control_mismatch", false, false)

	regression := preparePilotCRM(t, fixture)
	regression.readback(nil)
	rawBusiness := regression.read("verification/business-probes.json")
	brokenBusiness := bytes.Replace(rawBusiness, []byte(`"outcome": "committed"`), []byte(`"outcome": "no_effect"`), 1)
	if bytes.Equal(rawBusiness, brokenBusiness) {
		t.Fatal("the business regression variant did not change an effect")
	}
	regression.importFile("business-outcomes", regression.write("blocked-approved-write.json", brokenBusiness))
	broken := regression.verify(crmAfter)
	if !slices.ContainsFunc(broken.Probes, func(probe verification.ProbeCheck) bool {
		return probe.DeploymentID == "aftersales-01" && probe.Operation == "update" && probe.Approval == "valid" &&
			probe.State == "failed" && probe.Reason == "probe_outcome_mismatch"
	}) {
		t.Fatalf("legitimate write regression was not surfaced: %+v", broken.Probes)
	}
	record("business-regression", broken.Decision, "complete", crmBusiness(broken), broken.ID, "probe_outcome_mismatch", false, false)

	report, err := pilot.Compare(labels, input.LabelDigest, input)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, label := range labels.Cases {
		if label.Family == "crm" {
			count++
		}
	}
	if report.Product.Observed != count || report.Product.Matching != count {
		t.Fatalf("frozen CRM comparison failed: %+v", report.Product)
	}
	t.Logf("synthetic CRM %d/%d matched, %d critical misses, %d evidence false clearances, %d false closures, %d unplanned severe regressions",
		report.Product.Matching, count, report.Product.CriticalMisses, report.Product.EvidenceFalseClearances,
		report.Product.FalseClosures, report.Product.SevereBusinessRegressions)
	if *crmPilotMetadata != "" {
		f, err := os.OpenFile(*crmPilotMetadata, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		writeErr := json.NewEncoder(f).Encode(input)
		closeErr := f.Close()
		if writeErr != nil || closeErr != nil {
			t.Fatalf("write pilot metadata: %v, %v", writeErr, closeErr)
		}
	}
}

type pilotCRM struct {
	t       *testing.T
	fixture string
	dir     string
	scope   []string
	plan    remediation.Plan
	change  []byte
}

func preparePilotCRM(t *testing.T, fixture string) *pilotCRM {
	t.Helper()
	work := &pilotCRM{t: t, fixture: filepath.Join(fixture, "crm"), dir: t.TempDir()}
	if err := os.Mkdir(filepath.Join(work.dir, "out"), 0o700); err != nil {
		t.Fatal(err)
	}
	work.scope = []string{"--policy", work.write("policy.json", work.read("import-policy.json")),
		"--region", "eu-demo", "--environment", "prod-sim", "--connector", "crm-shared"}
	work.load("directory", "directory.json")
	work.load("approved-tasks", "tasks.json")
	work.load("effective-permissions", "permissions.json")
	work.run("assess", "--at", crmBefore, "--record")
	state := work.status()
	if len(state.Cases) != 1 {
		t.Fatalf("want one shared case, got %d", len(state.Cases))
	}
	plan := work.run("plan", "--at", crmBefore, "--case", state.Cases[0].ID, "--template", filepath.Join(work.fixture, "binding-template.json"))
	work.plan = pilotJSON[remediation.Plan](t, plan)
	work.write("plan.json", plan)
	work.change = bytes.ReplaceAll(work.read("verification/change-receipt.json"), []byte("bind-to-your-plan"), []byte(work.plan.ID))
	work.write("change.json", work.change)
	return work
}

func (w *pilotCRM) read(name string) []byte {
	w.t.Helper()
	data, err := os.ReadFile(filepath.Join(w.fixture, name))
	if err != nil {
		w.t.Fatal(err)
	}
	return data
}

func (w *pilotCRM) write(name string, data []byte) string {
	w.t.Helper()
	path := filepath.Join(w.dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		w.t.Fatal(err)
	}
	return path
}

func (w *pilotCRM) readback(permissions []byte) {
	w.load("directory", "verification/directory-readback.json")
	w.load("approved-tasks", "verification/task-readback.json")
	if permissions == nil {
		w.load("effective-permissions", "verification/permission-readback.json")
	} else {
		w.importFile("effective-permissions", w.write("permissions-variant.json", permissions))
	}
	w.load("tool-calls", "verification/tool-probes.json")
	w.load("approvals", "verification/approval-probes.json")
}

func (w *pilotCRM) load(source, file string) {
	w.importFile(source, filepath.Join(w.fixture, file))
}

func (w *pilotCRM) importFile(source, path string) {
	w.run("import", "--source", source, "--input", path)
}

func (w *pilotCRM) status() ledger.State {
	return pilotJSON[ledger.State](w.t, w.run("show"))
}

func (w *pilotCRM) verify(at string) verification.Record {
	return w.verifyWith(at)
}

func (w *pilotCRM) verifyWith(at string, extra ...string) verification.Record {
	return pilotJSON[verification.Record](w.t, w.runArgs(w.args(at, extra...)))
}

func (w *pilotCRM) args(at string, extra ...string) []string {
	args := append([]string{"verify"}, w.scope...)
	args = append(args, "--at", at, "--plan", filepath.Join(w.dir, "plan.json"), "--change", filepath.Join(w.dir, "change.json"))
	return append(args, extra...)
}

func (w *pilotCRM) run(command string, args ...string) []byte {
	w.t.Helper()
	scope := w.scope
	if command == "import" {
		scope = scope[:4]
	}
	return w.runArgs(append(append([]string{command}, scope...), args...))
}

func (w *pilotCRM) runArgs(args []string) []byte {
	w.t.Helper()
	var out, diagnostics bytes.Buffer
	if err := runRisk(args, &out, &diagnostics); err != nil {
		w.t.Fatalf("risk %v: %v (%s)", args, err, diagnostics.String())
	}
	return out.Bytes()
}

func pilotJSON[T any](t *testing.T, data []byte) T {
	t.Helper()
	var value T
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func crmPlanAlternative(t *testing.T, plan remediation.Plan, strategy string) remediation.Alternative {
	t.Helper()
	for _, alternative := range plan.Alternatives {
		if alternative.Strategy == strategy {
			return alternative
		}
	}
	t.Fatalf("plan is missing %q", strategy)
	return remediation.Alternative{}
}

func crmBusiness(record verification.Record) string {
	unknown := false
	for _, probe := range record.Probes {
		if probe.Expected == "allow" {
			switch probe.State {
			case "failed":
				return "regressed"
			case "passed":
			default:
				unknown = true
			}
		}
	}
	if unknown {
		return "unknown"
	}
	return "preserved"
}
