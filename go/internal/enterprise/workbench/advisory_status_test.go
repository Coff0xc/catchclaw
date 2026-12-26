package workbench

import (
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func vendorReport(t *testing.T, deployment string, minute int, withdrawn bool) supply.Report {
	t.Helper()
	var r supply.Report
	if err := json.Unmarshal(advisoryFile(t, "discovery").Raw, &r); err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(r.Findings, func(f supply.Finding) bool { return f.DeploymentID == deployment })
	if i < 0 {
		t.Fatal("missing deployment")
	}
	r.Findings = r.Findings[i : i+1]
	f := &r.Findings[0]
	at := time.Date(2026, 12, 20, 12, minute, 0, 0, time.UTC)
	r.At, r.KnownAt = at.Add(time.Minute), at.Add(time.Minute)
	if withdrawn {
		f.Advisory.Status, f.Advisory.Releases = "withdrawn", []ingest.SupplyRelease{}
		f.Decision, f.Reason = "needs_evidence", "vendor_advisory_withdrawn"
	}
	proof := &f.Evidence[2]
	proof.ObservedAt = at
	key := f.Advisory.Status + at.String()
	proof.Observation = evidence.HashBytes([]byte("vendor-" + key))
	proof.SourceRun = evidence.HashBytes([]byte("batch-" + key))
	r.Coverage[2].SourceRun = proof.SourceRun
	return r
}

func serviceCases(t *testing.T, h http.Handler) map[string]Summary {
	t.Helper()
	var list workspaceView
	res := request(h, "GET", "/api/cases")
	if res.Code != http.StatusOK || json.Unmarshal(res.Body.Bytes(), &list) != nil {
		t.Fatal("list cases", res.Code)
	}
	out := map[string]Summary{}
	for _, c := range list.Cases {
		if c.Context == "DEMO-MCP-01" {
			out[c.Subject] = c
		}
	}
	if len(out) != 3 {
		t.Fatal("lost deployment")
	}
	return out
}

func assertVendorHold(t *testing.T, w snapshot, h http.Handler, status, reason string) {
	t.Helper()
	g := mcpAdvisory(t, w)
	if g.Status != status || g.Pending != 3 || g.Ready+g.Reopened+g.Affected != 0 || len(g.Releases) > 0 {
		t.Fatal("unexpected bulletin totals", g)
	}
	items := serviceCases(t, h)
	overview := getOverview(t, h, "")
	triage := readTriage(t, h, triageFilter{Domain: "cases", Group: "incomplete", Search: g.AdvisoryID})
	if triage.Matched != 3 || len(triage.Rows) != 3 || overview.Delivery.Exercises != 0 || overview.Delivery.Uncertain < 3 {
		t.Fatal("work items or handoff denominator disagrees", triage, overview.Delivery)
	}
	for _, d := range g.Deployments {
		c := items[d.DeploymentID]
		hold := c.AdvisoryHold
		if hold == nil || d.Decision != "needs_evidence" || c.Decision != d.Decision || d.Reason != reason || c.ID != d.CaseID ||
			hold.Status != status || hold.Reason != reason || hold.GroupID != g.ID || !hold.VendorAt.Equal(g.VendorAt) || !hold.VendorKnownAt.Equal(g.VendorKnownAt) ||
			c.Lifecycle.Risk != risk.Unknown || c.Lifecycle.State != risk.StatePending || c.Lifecycle.Reason != reason || c.Lifecycle.CloseRecommended || len(d.FixedVersions) != 0 {
			t.Fatal("inconsistent hold", c, d)
		}
		if v := getCase(t, h, c.ID); !reflect.DeepEqual(v.Summary, c) || v.Delivery != nil {
			t.Fatal("unexpected detail or receipt", v.Summary)
		}
		if !slices.ContainsFunc(overview.Notices, func(n notice) bool { return n.ID == c.ID && n.Reason == "incomplete" && n.Latest && n.Unread }) ||
			!slices.ContainsFunc(triage.Rows, func(r triageRow) bool {
				return r.CaseID == c.ID && r.Decision == c.Decision && r.Label != nil && *r.Label == hold.Label
			}) {
			t.Fatal("missing pending notice or bilingual triage row", c.Subject)
		}
		brief, ok := w.brief(c.ID)
		if !ok || brief.supported || !strings.Contains(brief.ZH, hold.Label.ZH) || !strings.Contains(brief.EN, hold.Label.EN) ||
			!strings.Contains(brief.EN, briefTime(hold.VendorAt)) || !strings.Contains(brief.ZH, briefTime(hold.VendorKnownAt)) {
			t.Fatal("inconsistent handoff", brief)
		}
	}
	t.Logf("%s affected=%d pending=%d closure=%d vendor=%s known=%s", g.Status, g.Affected, g.Pending, g.Ready, g.VendorAt, g.VendorKnownAt)
}

func TestAdvisoryStatusSharedAcrossWorkspaceAndRestart(t *testing.T) {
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
	upload := func(files ...Artifact) {
		t.Helper()
		if res := request(h, "POST", "/api/reports", files...); res.Code != 200 {
			t.Fatal(res.Code, res.Body)
		}
	}
	upload(advisoryFile(t, "discovery"), advisoryFile(t, "mcp-repair"))
	before := s.read()
	original := briefCase(t, before, "mcp-secondary")
	id := original.ID
	route := "/api/cases/" + id
	cmd, _ := json.Marshal(assignmentCommand{Action: "assign", Assignee: "on-call", Reference: "demo-7", Due: time.Now().UTC().Add(time.Hour)})
	if res := protectedRequest(h, "", "POST", route+"/handoff", string(cmd)); res.Code != 200 {
		t.Fatal(res.Body)
	}
	open := func() *confirmation {
		t.Helper()
		res := protectedRequest(h, "", "GET", route+"/brief", "")
		var b caseBrief
		if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &b) != nil {
			t.Fatal("brief", res.Code)
		}
		return b.Confirmation
	}
	confirm := func(c *confirmation, status int) {
		t.Helper()
		if c == nil {
			t.Fatal("missing confirmation")
		}
		if res := protectedRequest(h, "", "POST", route+"/receipt", receiptBody(c)); res.Code != status {
			t.Fatal("receipt", res.Code)
		}
	}
	old := open()
	confirm(old, 200)
	for _, n := range getOverview(t, h, "").Notices {
		if n.ID == id && acknowledge(h, "", n) != 200 {
			t.Fatal("mark initial case read")
		}
	}
	withdrawal := advisoryInput(t, vendorReport(t, "mcp-live", 44, true))
	upload(withdrawal)
	current := s.read()
	assertVendorHold(t, current, h, "withdrawn", "vendor_advisory_withdrawn")
	held := current.byID[id]
	if held.AdvisoryHold.LocalDecision != "affected" || held.Lifecycle.Observation != "affected" ||
		!reflect.DeepEqual(held.Events, original.Events) || held.Owner != original.Owner || !held.At.Equal(original.At) ||
		held.AdvisoryHold.VendorAt.Minute() != 44 || held.AdvisoryHold.VendorKnownAt.Minute() != 45 || original.Decision != "affected" || original.AdvisoryHold != nil {
		t.Fatal("lost original deployment evidence or modified a previous snapshot")
	}
	if open() != nil {
		t.Fatal("pending deployment can confirm")
	}
	confirm(old, 409)
	upload(withdrawal)
	if !reflect.DeepEqual(current.summaries, s.read().summaries) || current.inbox.changed[id] != s.read().inbox.changed[id] {
		t.Fatal("duplicate advanced a notice")
	}
	if err = s.close(); err != nil {
		t.Fatal(err)
	}
	s, err = newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h = s.handler(localHost)
	assertVendorHold(t, s.read(), h, "withdrawn", "vendor_advisory_withdrawn")
	if !reflect.DeepEqual(current.summaries, s.read().summaries) {
		t.Fatal("restart changed the projection")
	}
	confirm(old, 409)
	// Only the supplier's statement changed. No sibling runtime is refreshed.
	upload(advisoryInput(t, vendorReport(t, "mcp-live", 49, false)))
	g := mcpAdvisory(t, s.read())
	if g.Status != "active" || g.VendorAt.Minute() != 49 || g.Affected != 1 || g.Pending != 2 || g.Ready != 0 || g.Reopened != 0 {
		t.Fatal("supplier correction refreshed a stale runtime", g)
	}
	restored := serviceCases(t, h)["mcp-secondary"]
	if restored.AdvisoryHold != nil || restored.Decision != "affected" || restored.Lifecycle.Round != original.Lifecycle.Round || !restored.At.Equal(original.At) {
		t.Fatal("correction changed the wrong evidence", restored)
	}
	confirm(old, 409)
	row := s.access.deliveryAuthority().row(s.read(), s.read().byID[id], principal{Name: "local", Role: "admin"})
	if row == nil || row.State != "stale" || row.Previous.IsZero() || !row.Received.IsZero() {
		t.Fatal("receipt resurrected", row)
	}
	next := open()
	if next == nil || next.Revision == old.Revision {
		t.Fatal("correction reused a prior receipt")
	}
	confirm(next, 200)
	if getOverview(t, h, "").Delivery.Exercises != 1 {
		t.Fatal("fresh exercise acknowledgement not counted")
	}
	// A single delivery batch may already contain a withdrawal and its
	// correction. Matching final counts alone must not revive the receipt.
	upload(advisoryInput(t, vendorReport(t, "mcp-live", 51, true)),
		advisoryInput(t, vendorReport(t, "mcp-live", 55, false)))
	confirm(next, 409)
	if c := s.read().byID[id]; c.Decision != "affected" || !reflect.DeepEqual(c.Events, original.Events) ||
		getOverview(t, h, "").Delivery.Exercises != 0 {
		t.Fatal("same-batch correction reused an old handoff")
	}
}
