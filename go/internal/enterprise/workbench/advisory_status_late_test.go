package workbench

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestAdvisoryStatusLateConflictAndIndependentRecheck(t *testing.T) {
	discovery, repair := advisoryFile(t, "discovery"), advisoryFile(t, "mcp-repair")
	// Arrives after the repair but belongs to a previous deployment cutoff.
	// The supplier made two incompatible statements for the same instant.
	late := vendorReport(t, "mcp-live", 0, true)
	late.At = late.At.Add(3 * time.Minute)
	late.KnownAt = late.KnownAt.Add(44 * time.Minute)
	contrary := advisoryInput(t, late)
	original := mergeAdvisories(t, snapshot{}, discovery, repair)
	held := mergeAdvisories(t, original, contrary)
	reverse := mergeAdvisories(t, snapshot{}, contrary, repair, discovery, contrary)
	a, b := mcpAdvisory(t, held), mcpAdvisory(t, reverse)
	if a.Status != "conflicting_reports" || a.VendorAt.Minute() != 0 || a.VendorKnownAt.Minute() != 45 || a.Pending != 3 || a.Ready+a.Affected != 0 ||
		!reflect.DeepEqual(held.summaries, reverse.summaries) || a.Status != b.Status || !a.VendorKnownAt.Equal(b.VendorKnownAt) {
		t.Fatal("vendor conflict ignored because of deployment ordering", a, b)
	}
	c := briefCase(t, held, "mcp-live")
	if c.Decision != "needs_evidence" || c.AdvisoryHold == nil || c.AdvisoryHold.LocalDecision != "ready_to_close" || c.AdvisoryHold.Reason != "vendor_statements_conflict" ||
		c.Lifecycle.CloseRecommended || c.Lifecycle.Verification != "ready_to_close" || c.Lifecycle.Observation != "fixed" || c.At.Minute() != 21 ||
		c.Events[0].Review == nil || !c.Events[0].Review.CloseRecommended || c.Events[0].Decision != "ready_to_close" {
		t.Fatal("historical review or current hold lost", c)
	}
	// A sibling's later report can resolve the statement conflict, but
	// cannot supply new runtime evidence or refresh a closure recommendation.
	newer := advisoryInput(t, vendorReport(t, "mcp-secondary", 49, false))
	fixed := mergeAdvisories(t, held, newer)
	g := mcpAdvisory(t, fixed)
	live := fixed.byID[c.ID]
	if g.Status != "active" || g.Affected != 1 || g.Pending != 2 || g.Ready != 0 || live.AdvisoryHold == nil || live.AdvisoryHold.Reason != "advisory_recheck_required" ||
		live.Lifecycle.CloseRecommended || deploymentFor(t, g, "mcp-live").Action != "verify_change" || !reflect.DeepEqual(c.Events, live.Events) {
		t.Fatal("a supplier correction substituted for independent review", g, live)
	}
	// A genuinely later review with its own statement and business result
	// restores the recommendation. No observation or import closes the case.
	var v supply.Verification
	if err := json.Unmarshal(repair.Raw, &v); err != nil {
		t.Fatal(err)
	}
	v.Change.AppliedAt = v.Change.AppliedAt.Add(41 * time.Minute)
	v.Change.ChangeRef = "repeat-change"
	v.Readback.At = v.Readback.At.Add(34 * time.Minute)
	v.Readback.KnownAt = v.Readback.At
	proof := &v.Readback.Findings[0].Evidence[1]
	proof.ObservedAt = v.Readback.At.Add(-time.Minute)
	proof.Observation = evidence.HashBytes([]byte("later-runtime"))
	proof.SourceRun = evidence.HashBytes([]byte("later-runtime-batch"))
	v.Readback.Coverage[1].SourceRun = proof.SourceRun
	v.Business.Evidence.ObservedAt = proof.ObservedAt
	v.Business.Evidence.Observation = evidence.HashBytes([]byte("later-business"))
	v.Business.Evidence.SourceRun = evidence.HashBytes([]byte("later-business-batch"))
	v.Business.Coverage.SourceRun = v.Business.Evidence.SourceRun
	stale := mergeAdvisories(t, fixed, advisoryInput(t, v))
	if stale.byID[c.ID].Lifecycle.CloseRecommended {
		t.Fatal("new business result reused disputed vendor proof")
	}
	vendor := vendorReport(t, "mcp-live", 49, false)
	v.Readback.Findings[0].Evidence[2] = vendor.Findings[0].Evidence[2]
	v.Readback.Coverage[2] = vendor.Coverage[2]
	reviewed := mergeAdvisories(t, fixed, advisoryInput(t, v))
	current := reviewed.byID[c.ID]
	if !current.Lifecycle.CloseRecommended || current.Decision != "ready_to_close" || current.AdvisoryHold != nil || current.Lifecycle.State != "pending_verification" || mcpAdvisory(t, reviewed).Ready != 1 {
		t.Fatal("fresh independent evidence could not restore review", current)
	}
}

func TestAdvisoryStatusIsolation(t *testing.T) {
	start := mergeAdvisories(t, snapshot{}, advisoryFile(t, "discovery"), advisoryFile(t, "mcp-repair"))
	base := mcpAdvisory(t, start)
	for key, mutate := range map[string]func(*supply.Report){
		"tenant":      func(r *supply.Report) { r.TenantID = "other" },
		"region":      func(r *supply.Report) { r.Region = "other" },
		"environment": func(r *supply.Report) { r.Scope.Environment = "other" },
		"connector":   func(r *supply.Report) { r.Scope.Connector = "other" },
		"origin":      func(r *supply.Report) { r.Findings[0].Dependency.Origin = "other" },
		"publisher":   func(r *supply.Report) { r.Findings[0].Dependency.Publisher = "other" },
		"kind":        func(r *supply.Report) { r.Findings[0].Dependency.Kind = "model" },
		"product":     func(r *supply.Report) { r.Findings[0].Dependency.Product = "other" },
		"advisory":    func(r *supply.Report) { r.Findings[0].AdvisoryID = "OTHER-01" },
	} {
		t.Run(key, func(t *testing.T) {
			r := vendorReport(t, "mcp-live", 44, true)
			mutate(&r)
			f := &r.Findings[0]
			f.Advisory.AdvisoryID = f.AdvisoryID
			f.Advisory.SupplyComponent = f.Dependency.SupplyComponent
			f.Runtime.SupplyComponent = f.Dependency.SupplyComponent
			w := mergeAdvisories(t, start, advisoryInput(t, r))
			if len(w.Cases) != len(start.Cases)+1 || !reflect.DeepEqual(base, mcpAdvisory(t, w)) {
				t.Fatal("unrelated vendor displaced advisory")
			}
			for id, c := range start.byID {
				if !reflect.DeepEqual(w.byID[id], c) {
					t.Fatal("changed unrelated deployment", c.Subject)
				}
			}
		})
	}
}

func TestAdvisoryStatusManifestAndReusedExport(t *testing.T) {
	discovery, repair := advisoryFile(t, "discovery"), advisoryFile(t, "mcp-repair")
	withdrawn := advisoryInput(t, vendorReport(t, "mcp-secondary", 44, true))
	reused := firstSupply(t)
	reused.At = reused.At.Add(50 * time.Minute)
	reused.KnownAt = reused.At
	// The earlier vendor proof remains at 12:00 even with a later cutoff.
	files := []Artifact{discovery, repair, withdrawn, advisoryInput(t, reused)}
	w := mergeAdvisories(t, snapshot{}, files...)
	g := mcpAdvisory(t, w)
	if g.Status != "withdrawn" || g.VendorAt.Minute() != 44 || g.Pending != 3 || g.Ready != 0 {
		t.Fatal("new report reused old vendor statement", g)
	}
	dir := t.TempDir()
	m := manifest{Schema: schema, Mode: "synthetic", Reports: []string{"discovery.json", "repair.json", "withdrawn.json", "later.json"}}
	for i, f := range files {
		saveJSON(t, dir, m.Reports[i], f.Raw)
	}
	saveJSON(t, dir, "workspace.json", m)
	loaded, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	check := loaded.Check()
	for _, c := range check.Cases {
		current := w.byID[c.ID]
		if c.Lifecycle != nil || current == nil || c.Decision != current.Decision || !reflect.DeepEqual(c.AdvisoryHold, current.AdvisoryHold) ||
			!reflect.DeepEqual(c.Events[0].Facts, current.Events[0].Facts) {
			t.Fatal("manifest and interactive disposition differ", c.Subject)
		}
	}
}
