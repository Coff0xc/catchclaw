package workbench

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func advisoryFile(t *testing.T, stage string) Artifact {
	t.Helper()
	name := "supply-" + stage + ".json"
	data, err := samples.ReadFile("sample/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return Artifact{Filename: name, Raw: data}
}

func advisoryInput(t *testing.T, v any) Artifact {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return Artifact{Filename: "another-report.json", Raw: raw}
}

func mergeAdvisories(t *testing.T, w snapshot, files ...Artifact) snapshot {
	t.Helper()
	out, err := w.merge(files)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func mcpAdvisory(t *testing.T, w snapshot) advisoryView {
	t.Helper()
	for _, g := range w.advisories() {
		if g.AdvisoryID == "DEMO-MCP-01" && g.Publisher == "cirrus" && g.Origin == "registry-b" &&
			g.Product == "catalog-mcp" && g.Kind == "mcp_service" && g.Scope.TenantID == "example-enterprise" &&
			g.Scope.Region == "eu-demo" && g.Scope.Environment == "prod-sim" && g.Scope.Connector == "dependency-inventory" {
			return g
		}
	}
	t.Fatal("MCP bulletin missing")
	return advisoryView{}
}

func deploymentFor(t *testing.T, g advisoryView, id string) advisoryDeployment {
	t.Helper()
	for _, d := range g.Deployments {
		if d.DeploymentID == id {
			return d
		}
	}
	t.Fatalf("%s not found", id)
	return advisoryDeployment{}
}

func TestAdvisoryThreeDeploymentsAndOneRecurrence(t *testing.T) {
	initial, repair, follow := advisoryFile(t, "discovery"), advisoryFile(t, "mcp-repair"), advisoryFile(t, "recurrence")
	w := mergeAdvisories(t, snapshot{}, initial)
	start := mcpAdvisory(t, w)
	if start.Status != "active" || start.Affected != 2 || start.Total != 3 || start.Pending != 1 || start.Ready != 0 || start.Reopened != 0 ||
		len(w.advisories()) != 3 || len(start.Releases) != 3 {
		t.Fatalf("initial projection %+v", start)
	}
	live := deploymentFor(t, start, "mcp-live")
	if live.Version != "1.3.0" || live.Decision != "affected" || live.Action != "upgrade_and_verify" || live.Round != 1 ||
		!slices.Equal(live.FixedVersions, []string{"1.3.1"}) || !strings.Contains(live.ActionEN, "1.3.1") || !strings.Contains(live.ActionZH, "1.3.1") {
		t.Fatal(live)
	}
	unknown := deploymentFor(t, start, "mcp-unknown")
	if unknown.Decision != "needs_evidence" || unknown.Version != "" || unknown.Action != "collect_runtime" || !slices.Contains(unknown.Missing, "runtime_version") {
		t.Fatal(unknown)
	}
	w = mergeAdvisories(t, w, repair)
	fixed := mcpAdvisory(t, w)
	verified := deploymentFor(t, fixed, "mcp-live")
	if fixed.Total != 3 || fixed.Affected != 1 || fixed.Pending != 1 || fixed.Ready != 1 || fixed.Reopened != 0 ||
		verified.CaseID != live.CaseID || verified.Decision != "ready_to_close" || verified.Action != "review_closure" ||
		verified.BusinessCheck != "dependency-smoke" || verified.VerifiedAt.Minute() != 21 || verified.Version != "1.3.1" {
		t.Fatalf("review %+v", fixed)
	}
	w = mergeAdvisories(t, w, follow)
	g := mcpAdvisory(t, w)
	if g.Total != 3 || g.Affected != 2 || g.Pending != 1 || g.Ready != 0 || g.Reopened != 1 || g.At.Minute() != 31 || g.VendorAt.Minute() != 0 || w.advisories()[0].ID != g.ID {
		t.Fatalf("rollback %+v", g)
	}
	now := g.Deployments[0]
	if !now.Reopened || now.AlertID == "" || now.Round != 2 || now.CaseID != live.CaseID || now.Decision != "reopened" ||
		now.Action != "review_rollback" || now.VerifiedVersion != "1.3.1" || !now.VerifiedAt.Equal(verified.VerifiedAt) ||
		now.ObservedAt.Minute() != 30 || now.Version != "1.3.0" || now.Revision != "runtime-rollback" ||
		!strings.Contains(now.ActionZH, "dependency-smoke") || !strings.Contains(now.ActionEN, "1.3.1") ||
		now.Filename != follow.Filename || len(w.byID[live.CaseID].Events) != 3 {
		t.Fatalf("reopened case %+v", now)
	}
	secondary := deploymentFor(t, g, "mcp-secondary")
	if secondary.Action != "confirm_runtime" || secondary.ObservedAt.Minute() != 0 || secondary.At.Minute() != 5 || secondary.Filename != initial.Filename ||
		secondary.Version != "1.3.0" || secondary.AlertID != "" || !secondary.VerifiedAt.IsZero() || secondary.BusinessCheck != "" || !reflect.DeepEqual(unknown, deploymentFor(t, g, "mcp-unknown")) {
		t.Fatal("one deployment borrowed a sibling's evidence")
	}
	for _, d := range g.Deployments {
		if d.Owner != "owner-"+d.DeploymentID || d.ActionZH == "" || d.ActionEN == "" || d.Artifact == "" {
			t.Fatal(d)
		}
	}
	replay := mergeAdvisories(t, w, follow, initial, repair)
	if !reflect.DeepEqual(g, mcpAdvisory(t, replay)) || !reflect.DeepEqual(g, mcpAdvisory(t, w)) {
		t.Fatal("duplicate reports changed live actions")
	}
	t.Logf("%s total %d, affected %d, pending %d, ready %d, reopened %d", g.AdvisoryID, g.Total, g.Affected, g.Pending, g.Ready, g.Reopened)
}

func TestAdvisoryReversedArrivalAndReadOnlySnapshot(t *testing.T) {
	early, late := advisoryFile(t, "discovery"), advisoryFile(t, "recurrence")
	w := mergeAdvisories(t, snapshot{}, late)
	only := mcpAdvisory(t, w)
	if only.Total != 1 || only.Reopened != 1 || only.Deployments[0].VerifiedAt.Minute() != 21 {
		t.Fatal("embedded readback lost")
	}
	w = mergeAdvisories(t, w, early, advisoryFile(t, "mcp-repair"))
	g := mcpAdvisory(t, w)
	if g.Reopened != 1 || g.Deployments[0].AlertID != only.Deployments[0].AlertID || g.Deployments[0].Filename != late.Filename {
		t.Fatal("history import regressed or duplicated a recurrence")
	}
	loaded, err := Load("sample")
	if err != nil {
		t.Fatal(err)
	}
	fromManifest := indexWorkspace(loaded, nil)
	raw := mcpAdvisory(t, fromManifest)
	if raw.Total != 3 || raw.Reopened != 1 || raw.ID != g.ID || raw.Deployments[0].AlertID != g.Deployments[0].AlertID {
		t.Fatal(raw)
	}
	raw.Deployments[0].FixedVersions[0] = "changed"
	raw.Releases[0].Version = "changed"
	current := mcpAdvisory(t, fromManifest)
	if current.Releases[0].Version == "changed" || current.Deployments[0].FixedVersions[0] == "changed" {
		t.Fatal("projection mutated workspace")
	}
}

func firstSupply(t *testing.T) supply.Report {
	t.Helper()
	var r supply.Report
	if err := json.Unmarshal(advisoryFile(t, "discovery").Raw, &r); err != nil {
		t.Fatal(err)
	}
	r.Findings = r.Findings[:1]
	return r
}

func TestAdvisoryScopeOriginAndBindings(t *testing.T) {
	files := []Artifact{advisoryInput(t, firstSupply(t))}
	for _, mutate := range []func(*supply.Report){
		func(r *supply.Report) { r.Region = "elsewhere" },
		func(r *supply.Report) { r.TenantID = "another" },
		func(r *supply.Report) { r.Scope.Environment = "other" },
		func(r *supply.Report) { r.Scope.Connector = "another-inventory" },
		func(r *supply.Report) { r.Findings[0].Dependency.Publisher = "another" },
		func(r *supply.Report) { r.Findings[0].Dependency.Product = "another" },
		func(r *supply.Report) { r.Findings[0].Dependency.Kind = "model" },
		func(r *supply.Report) { r.Findings[0].Dependency.Origin = "another" },
	} {
		r := firstSupply(t)
		mutate(&r)
		f := &r.Findings[0]
		f.Runtime.SupplyComponent = f.Dependency.SupplyComponent
		f.Advisory.SupplyComponent = f.Dependency.SupplyComponent
		f.Dependency.OwnerRef = "different"
		f.Advisory.Releases[1].Version = "different"
		files = append(files, advisoryInput(t, r))
	}
	w := mergeAdvisories(t, snapshot{}, files...)
	if len(w.advisories()) != len(files) {
		t.Fatal("merged different scopes or publishers")
	}
	base := mcpAdvisory(t, w)
	if base.Total != 1 || base.Deployments[0].Owner != "owner-mcp-live" || !slices.Equal(base.Deployments[0].FixedVersions, []string{"1.3.1"}) {
		t.Fatal(base)
	}
	updated := firstSupply(t)
	updated.Findings[0].Dependency.BindingID = "mcp-live-v2"
	updated.Findings[0].Runtime.BindingID = "mcp-live-v2"
	w = mergeAdvisories(t, w, advisoryInput(t, updated), advisoryFile(t, "recurrence"))
	rows := mcpAdvisory(t, w)
	if rows.Total != 2 || rows.Reopened != 1 || rows.Deployments[0].BindingID != "mcp-live-v1" ||
		rows.Deployments[1].Reopened || rows.Deployments[1].CaseID == rows.Deployments[0].CaseID {
		t.Fatal("reopened an unrelated binding")
	}
}

func TestAdvisoryConflictWithdrawalAndNoInventedFix(t *testing.T) {
	original := advisoryFile(t, "discovery")
	r := firstSupply(t)
	r.Findings[0].Advisory.Releases[1].Version = "unverified-version"
	conflicted := mcpAdvisory(t, mergeAdvisories(t, snapshot{}, original, advisoryInput(t, r)))
	if conflicted.Status != "conflicting_reports" || conflicted.Pending != 3 || len(conflicted.Releases) != 0 {
		t.Fatal(conflicted)
	}
	for _, d := range conflicted.Deployments {
		if len(d.FixedVersions) > 0 || d.Action != "resolve_conflict" {
			t.Fatal(d)
		}
	}
	r = firstSupply(t)
	f := &r.Findings[0]
	f.Advisory.Releases = []ingest.SupplyRelease{{Version: "1.3.0", State: "affected"}}
	noFix := mcpAdvisory(t, mergeAdvisories(t, snapshot{}, advisoryInput(t, r))).Deployments[0]
	if noFix.Action != "collect_vendor" || len(noFix.FixedVersions) > 0 || strings.Contains(noFix.ActionZH, "1.3.1") {
		t.Fatal(noFix)
	}
	f.Advisory.Releases = []ingest.SupplyRelease{}
	f.Advisory.Status = "withdrawn"
	f.Decision, f.Reason = "needs_evidence", "vendor_advisory_withdrawn"
	r.At = r.At.Add(40 * time.Minute)
	r.KnownAt = r.At
	f.Evidence[2].ObservedAt = r.At.Add(-time.Minute)
	group := mcpAdvisory(t, mergeAdvisories(t, snapshot{}, original, advisoryFile(t, "mcp-repair"), advisoryInput(t, r)))
	if group.Status != "withdrawn" || group.Pending != 3 || group.Ready != 0 || group.Reopened != 0 {
		t.Fatal(group)
	}
	for _, d := range group.Deployments {
		if d.Action != "collect_vendor" || len(d.FixedVersions) > 0 {
			t.Fatal("withdrawn advice still recommends a patch")
		}
	}
}

func TestAdvisoryReviewCannotBorrowDifferentBinding(t *testing.T) {
	var v supply.Verification
	if err := json.Unmarshal(advisoryFile(t, "recurrence").Raw, &v); err != nil {
		t.Fatal(err)
	}
	f := &v.FollowUp.Findings[0]
	f.Dependency.BindingID = "different-binding"
	f.Runtime.BindingID = "different-binding"
	v.Decision, v.Reason = "needs_evidence", "fresh_follow_up_missing"
	w := mergeAdvisories(t, snapshot{}, advisoryFile(t, "discovery"), advisoryInput(t, v))
	d := deploymentFor(t, mcpAdvisory(t, w), "mcp-live")
	if d.Action != "confirm_binding" || d.Version != "" || d.Revision != "" || d.Reopened || d.BindingID != "mcp-live-v1" {
		t.Fatal("wrong binding supplied an actionable deployment")
	}
}

func TestAdvisoryNewRoundOnlyAfterAnotherVerifiedRepair(t *testing.T) {
	input := advisoryFile(t, "recurrence")
	w := mergeAdvisories(t, snapshot{}, input)
	first := mcpAdvisory(t, w).Deployments[0]
	var old, v supply.Verification
	if err := json.Unmarshal(input.Raw, &old); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(input.Raw, &v); err != nil {
		t.Fatal(err)
	}
	v.Baseline = *old.FollowUp
	v.Change.ChangeRef = "another-change"
	v.Change.ExpectedRevision = "runtime-upgraded-again"
	v.Change.AppliedAt = v.Change.AppliedAt.Add(30 * time.Minute)
	advance := func(r *supply.Report, revision string) {
		r.At = r.At.Add(30 * time.Minute)
		r.KnownAt = r.At
		r.Findings[0].Runtime.EffectiveRevision = revision
		p := &r.Findings[0].Evidence[1]
		p.ObservedAt = r.At.Add(-time.Minute)
		p.Observation = evidence.HashBytes([]byte("observation-" + revision))
		p.SourceRun = evidence.HashBytes([]byte("run-" + revision))
		r.Coverage[1].SourceRun = p.SourceRun
	}
	advance(&v.Readback, v.Change.ExpectedRevision)
	advance(v.FollowUp, "runtime-reverted-again")
	v.Business.Evidence.ObservedAt = v.Readback.At.Add(-time.Minute)
	v.Business.Evidence.Observation = evidence.HashBytes([]byte("new-business-observation"))
	v.Business.Evidence.SourceRun = evidence.HashBytes([]byte("new-business-run"))
	v.Business.Coverage.SourceRun = v.Business.Evidence.SourceRun
	repair := v
	repair.FollowUp = nil
	repair.Decision, repair.Reason, repair.CloseRecommended = "ready_to_close", "fixed_version_and_business_verified", true
	w = mergeAdvisories(t, w, advisoryInput(t, repair))
	if row := mcpAdvisory(t, w).Deployments[0]; row.AlertID != "" || row.Round != 2 || row.Decision != "ready_to_close" {
		t.Fatal("new verification must retire the current alert")
	}
	follow := advisoryInput(t, v)
	w = mergeAdvisories(t, w, follow)
	last := mcpAdvisory(t, w)
	live := last.Deployments[0]
	if last.Reopened != 1 || live.Round != 3 || live.CaseID != first.CaseID || live.AlertID == "" || live.AlertID == first.AlertID ||
		live.Revision != "runtime-reverted-again" || live.VerifiedAt.Minute() != 51 {
		t.Fatalf("incorrect second recurrence %+v", live)
	}
	if !reflect.DeepEqual(last, mcpAdvisory(t, mergeAdvisories(t, w, follow, input))) {
		t.Fatal("duplicate round")
	}
}

func TestAdvisoryJSONIdentityAndPartialRuntime(t *testing.T) {
	w := mergeAdvisories(t, snapshot{}, advisoryFile(t, "discovery"))
	row := deploymentFor(t, mcpAdvisory(t, w), "mcp-unknown")
	if !slices.Equal(row.Missing, []string{"runtime_version"}) || !strings.Contains(row.ActionEN, "runtime-v1") || !strings.Contains(row.ActionZH, "runtime-v1") {
		t.Fatal("known runtime revision incorrectly listed as missing")
	}
	data, err := json.Marshal(mcpAdvisory(t, w))
	if err != nil {
		t.Fatal(err)
	}
	var result map[string]any
	if err := json.Unmarshal(data, &result); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"id", "advisory_id", "scope", "component_kind", "publisher_ref", "product_ref", "origin_ref", "deployments", "releases", "total"} {
		if result[k] == nil {
			t.Fatalf("field %s not present on the wire", k)
		}
	}
}
