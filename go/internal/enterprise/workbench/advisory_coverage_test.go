package workbench

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

func TestAdvisoryCoverageDiscoveryWire(t *testing.T) {
	h := InteractiveHandler(localHost)
	if res := request(h, "POST", "/api/advisories/sample/discovery"); res.Code != 200 {
		t.Fatal("discovery", res.Code)
	}
	res := request(h, "GET", "/api/advisories")
	var api struct {
		Groups []struct {
			Total, Affected, Pending, Ready int
			Monitoring                      *int
		} `json:"groups"`
		SupplyTotal int                 `json:"supply_total"`
		Unmatched   []map[string]string `json:"unmatched"`
		Next        string              `json:"next"`
	}
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &api) != nil || len(api.Groups) != 3 || api.Next != "upgrade" {
		t.Fatal("invalid discovery response")
	}
	for _, g := range api.Groups {
		if g.Monitoring == nil || g.Total != g.Affected+g.Pending+g.Ready+*g.Monitoring {
			t.Errorf("missing or inconsistent counts: %+v", g)
		}
	}
	if api.SupplyTotal != 8 || len(api.Unmatched) != 1 {
		t.Fatalf("supply_total=%d unmatched=%d", api.SupplyTotal, len(api.Unmatched))
	}
	v := api.Unmatched[0]
	if len(v) != 3 || v["subject"] != "plugin-other" || v["reason"] != "advisory_id_missing" || len(v["case_id"]) != 64 {
		t.Fatal("missing or overbroad unmatched projection", v)
	}
	c := getCase(t, h, v["case_id"])
	if c.Subject != "plugin-other" || c.Context != "" || c.Decision != "needs_evidence" || c.Lifecycle.CloseRecommended {
		t.Fatal("wrong unmatched case")
	}
}

func coverageFixture(t *testing.T) *deliveryFixture {
	t.Helper()
	path, keys := makePolicy(t)
	f := &deliveryFixture{t: t, dir: t.TempDir(), policy: path, key: keys}
	f.open()
	t.Cleanup(func() { _ = f.s.close() })
	return f
}

// Reconcile against the ordinary cases endpoint rather than the group total.
// Each currently visible supply case must have exactly one destination.
func readAdvisoryPage(t *testing.T, f *deliveryFixture) advisoryListing {
	t.Helper()
	var list workspaceView
	var page advisoryListing
	if json.Unmarshal(f.call("viewer", "GET", "/api/cases", "", 200), &list) != nil ||
		json.Unmarshal(f.call("viewer", "GET", "/api/advisories", "", 200), &page) != nil ||
		page.Groups == nil || page.Unmatched == nil {
		t.Fatal("invalid case or advisory response")
	}
	want := map[string]Summary{}
	for _, item := range list.Cases {
		if item.Kind == "supply" {
			want[item.ID] = item
		}
	}
	if page.SupplyTotal != len(want) {
		t.Fatalf("supply total %d, expected %d", page.SupplyTotal, len(want))
	}
	for _, g := range page.Groups {
		if g.Total != len(g.Deployments) || g.Total != g.Affected+g.Pending+g.Ready+g.Monitoring || g.Reopened > g.Affected {
			t.Fatal("inconsistent totals for", g.AdvisoryID)
		}
		for _, d := range g.Deployments {
			c, ok := want[d.CaseID]
			if !ok || c.Subject != d.DeploymentID || c.Context != g.AdvisoryID || c.Scope != g.Scope {
				t.Fatal("missing, duplicate or unrelated deployment", d.CaseID)
			}
			if d.Decision == "ready_to_close" && (!c.Lifecycle.CloseRecommended || !c.Reviewed || d.VerifiedAt.IsZero() || d.BusinessCheck == "") {
				t.Fatal("recommendation lacks verification", c.Subject)
			}
			if d.Action == "monitor" && (c.Lifecycle.CloseRecommended || d.Decision != "fixed" && d.Decision != "unaffected") {
				t.Fatal("monitoring confused with a recommendation", c.Subject)
			}
			delete(want, d.CaseID)
		}
	}
	for _, row := range page.Unmatched {
		c, ok := want[row.CaseID]
		if !ok || c.Subject != row.Subject || row.Reason == "" {
			t.Fatal("missing or duplicate unmatched case")
		}
		delete(want, row.CaseID)
	}
	if len(want) != 0 {
		t.Fatalf("%d cases disappeared from the page", len(want))
	}
	return page
}

func coverageGroup(t *testing.T, page advisoryListing, id string) advisoryView {
	t.Helper()
	for _, g := range page.Groups {
		if g.AdvisoryID == id {
			return g
		}
	}
	t.Fatal("missing advisory", id)
	return advisoryView{}
}

func TestAdvisoryCoverageProtectedStagesAndRestart(t *testing.T) {
	f := coverageFixture(t)
	f.call("viewer", "POST", "/api/advisories/sample/discovery", "", 403)
	if page := readAdvisoryPage(t, f); page.SupplyTotal != 0 || page.Next != "discovery" {
		t.Fatal("viewer modified empty workspace")
	}
	var previous advisoryListing
	for _, step := range []struct {
		stage, next               string
		affected, ready, reopened int
	}{
		{"discovery", "upgrade", 2, 0, 0},
		{"upgrade", "rollback", 1, 1, 0},
		{"rollback", "", 2, 0, 1},
		{"rollback", "", 2, 0, 1},
	} {
		f.call("operator", "POST", "/api/advisories/sample/"+step.stage, "", 200)
		page := readAdvisoryPage(t, f)
		if page.Next != step.next || page.SupplyTotal != 8 || len(page.Unmatched) != 1 || len(page.Groups) != 3 {
			t.Fatal("wrong workspace coverage after", step.stage)
		}
		plugin := coverageGroup(t, page, "DEMO-PLUGIN-01")
		clean := deploymentFor(t, plugin, "plugin-clean")
		if plugin.Total != 3 || plugin.Affected != 1 || plugin.Pending != 1 || plugin.Ready != 0 || plugin.Monitoring != 1 ||
			plugin.Reopened != 0 || clean.Decision != "fixed" || clean.Action != "monitor" || !clean.VerifiedAt.IsZero() {
			t.Fatal("wrong plugin disposition")
		}
		mcp := coverageGroup(t, page, "DEMO-MCP-01")
		if mcp.Total != 3 || mcp.Affected != step.affected || mcp.Pending != 1 || mcp.Ready != step.ready ||
			mcp.Monitoring != 0 || mcp.Reopened != step.reopened {
			t.Fatal("MCP outcome changed", step.stage)
		}
		if step.stage == "discovery" {
			path := "/api/cases/" + page.Unmatched[0].CaseID
			f.call("viewer", "GET", path, "", 200)
			f.call("viewer", "GET", path+"/brief", "", 403)
			f.call("viewer", "GET", "/api/reports/r1", "", 403)
		} else if !reflect.DeepEqual(plugin, coverageGroup(t, previous, "DEMO-PLUGIN-01")) ||
			!reflect.DeepEqual(previous.Unmatched, page.Unmatched) || previous.Next == "" && !reflect.DeepEqual(previous, page) {
			t.Fatal("unrelated stage or duplicate altered coverage")
		}
		f.open()
		if restored := readAdvisoryPage(t, f); !reflect.DeepEqual(restored, page) {
			t.Fatal("changed on restart", step.stage)
		}
		previous = page
	}
	// The full workspace also carries separate plugin and model reviews.
	// Only those deployments gain recommendations. Other domains stay out.
	f.call("operator", "POST", "/api/sample", "", 200)
	all := readAdvisoryPage(t, f)
	plugin := coverageGroup(t, all, "DEMO-PLUGIN-01")
	model := coverageGroup(t, all, "DEMO-MODEL-01")
	if all.SupplyTotal != 8 || len(all.Groups) != 3 || !reflect.DeepEqual(previous.Unmatched, all.Unmatched) ||
		plugin.Affected != 0 || plugin.Pending != 1 || plugin.Ready != 1 || plugin.Monitoring != 1 ||
		deploymentFor(t, plugin, "plugin-live").Decision != "ready_to_close" || deploymentFor(t, plugin, "plugin-clean").Action != "monitor" ||
		model.Total != 1 || model.Ready != 1 || !reflect.DeepEqual(coverageGroup(t, previous, "DEMO-MCP-01"), coverageGroup(t, all, "DEMO-MCP-01")) {
		t.Fatal("full sample lost a review, counted other domains or changed an unrelated case")
	}
	f.open()
	f.call("operator", "POST", "/api/sample", "", 200)
	if !reflect.DeepEqual(all, readAdvisoryPage(t, f)) {
		t.Fatal("duplicate full sample changed coverage after restart")
	}
}

func coverageFinding(t *testing.T, subject string) supply.Report {
	t.Helper()
	var r supply.Report
	if err := json.Unmarshal(advisoryFile(t, "discovery").Raw, &r); err != nil {
		t.Fatal(err)
	}
	r.Findings = slices.DeleteFunc(r.Findings, func(row supply.Finding) bool { return row.DeploymentID != subject })
	if len(r.Findings) != 1 {
		t.Fatal("missing synthetic deployment", subject)
	}
	return r
}

func TestAdvisoryCoveragePartialReportsAndWithdrawal(t *testing.T) {
	f := coverageFixture(t)
	publish := func(files ...Artifact) advisoryListing {
		t.Helper()
		if _, err := f.s.publish(files, leasedActor(t, f.s, f.key["operator"]), "import"); err != nil {
			t.Fatal(err)
		}
		return readAdvisoryPage(t, f)
	}
	unlinked := advisoryInput(t, coverageFinding(t, "plugin-other"))
	only := publish(unlinked, unlinked)
	if only.SupplyTotal != 1 || len(only.Unmatched) != 1 || len(only.Groups) != 0 {
		t.Fatal("unmatched-only import created a group or lost a case")
	}
	f.open()
	if !reflect.DeepEqual(only, readAdvisoryPage(t, f)) {
		t.Fatal("lost unmatched-only import on restart")
	}
	partial := publish(advisoryInput(t, coverageFinding(t, "plugin-clean")))
	if partial.SupplyTotal != 2 || coverageGroup(t, partial, "DEMO-PLUGIN-01").Monitoring != 1 {
		t.Fatal("partial import invented missing deployments")
	}
	full := publish(advisoryFile(t, "discovery"), unlinked)
	if full.SupplyTotal != 8 || !reflect.DeepEqual(only.Unmatched, full.Unmatched) {
		t.Fatal("overlap created extra evidence cases")
	}
	withdrawal := advisoryInput(t, vendorReport(t, "plugin-live", 40, true))
	held := publish(withdrawal, withdrawal)
	group := coverageGroup(t, held, "DEMO-PLUGIN-01")
	if group.Status != "withdrawn" || group.Total != 3 || group.Pending != 3 || group.Monitoring+group.Ready+group.Affected != 0 ||
		deploymentFor(t, group, "plugin-clean").Action != "collect_vendor" || !reflect.DeepEqual(held.Unmatched, only.Unmatched) {
		t.Fatal("withdrawal retained a release disposition or borrowed an unmatched case")
	}
	f.open()
	if !reflect.DeepEqual(held, publish(advisoryFile(t, "discovery"))) {
		t.Fatal("an old duplicate erased the hold")
	}
}

func TestAdvisoryCoverageUnmatchedIsolation(t *testing.T) {
	f := coverageFixture(t)
	missing := firstSupply(t)
	row := &missing.Findings[0]
	row.Dependency, row.Runtime, row.Advisory, row.Evidence = nil, nil, nil, nil
	row.Decision, row.Reason = "needs_evidence", "synthetic-private-reason"
	file := advisoryInput(t, missing)
	file.Filename = "synthetic-private-filename.json"
	publish := func(files ...Artifact) error {
		_, err := f.s.publish(files, leasedActor(t, f.s, f.key["operator"]), "import")
		return err
	}
	if err := publish(advisoryInput(t, firstSupply(t)), file); err != nil {
		t.Fatal(err)
	}
	page := readAdvisoryPage(t, f)
	if page.SupplyTotal != 2 || len(page.Groups) != 1 || page.Groups[0].Total != 1 || len(page.Unmatched) != 1 ||
		page.Unmatched[0].Subject != "mcp-live" || page.Unmatched[0].Reason != "match_unconfirmed" ||
		strings.Contains(string(f.call("viewer", "GET", "/api/advisories", "", 200)), "synthetic-private") {
		t.Fatal("same deployment and advisory ID supplied a false binding or copied report fields")
	}
	missing.TenantID = "other-tenant"
	if err := publish(advisoryInput(t, missing)); err == nil || !reflect.DeepEqual(page, readAdvisoryPage(t, f)) {
		t.Fatal("foreign cases changed the workspace")
	}
}

func TestAdvisoryCoverageRequiresIndependentVerification(t *testing.T) {
	unaffected := firstSupply(t)
	unaffected.Findings[0].Decision = "unaffected"
	unaffected.Findings[0].Runtime.ResolvedVersion = "1.2.0"
	input := advisoryFile(t, "mcp-repair")
	var v supply.Verification
	if err := json.Unmarshal(input.Raw, &v); err != nil {
		t.Fatal(err)
	}
	for _, report := range []supply.Report{unaffected, v.Readback} {
		w := mergeAdvisories(t, snapshot{}, advisoryInput(t, report))
		g := mcpAdvisory(t, w)
		if g.Total != 1 || g.Monitoring != 1 || g.Ready != 0 || g.Deployments[0].Action != "monitor" ||
			w.Cases[0].Lifecycle.CloseRecommended || w.Cases[0].Reviewed {
			t.Fatal("version evidence alone recommended closure", report.Findings[0].Decision)
		}
	}
	w := mergeAdvisories(t, snapshot{}, advisoryInput(t, v.Readback), input, input)
	g := mcpAdvisory(t, w)
	if g.Total != 1 || g.Monitoring != 0 || g.Ready != 1 || !w.Cases[0].Lifecycle.CloseRecommended || !w.Cases[0].Reviewed {
		t.Fatal("independent verification was lost or counted twice")
	}
}
