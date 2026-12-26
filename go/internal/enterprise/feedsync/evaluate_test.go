package feedsync

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
)

func mustRaw(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func project(t *testing.T, name string) Report {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	out, err := Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestNativeCompleteImport(t *testing.T) {
	out, err := Evaluate(Sample())
	if err != nil {
		t.Fatal(err)
	}
	want := Summary{Registered: 5, Confirmed: 2, Expected: 2, NeedsEvidence: 1, Usable: 9, Outstanding: 1, Unclaimed: 1}
	if out.State != "complete" || out.Summary != want || len(out.Gaps) != 0 || !out.ReadOnly || out.Trust != "declared_synthetic_sources" {
		t.Fatalf("unexpected assessment %s %+v, gaps %+v", out.State, out.Summary, out.Gaps)
	}
	var f examples
	if err := json.Unmarshal(fixture, &f); err != nil {
		t.Fatal(err)
	}
	var batches []ingest.Batch
	for _, x := range []Export{f.Inventory, f.Gateway, f.External} {
		route, err := f.Policy.Authorize(x.SourceID, f.Policy.Region)
		if err != nil {
			t.Fatal(err)
		}
		if x.SourceID != f.Inventory.SourceID {
			x.Cursor = x.SourceID + "-c1"
		}
		b, err := ingest.Normalize(route, mustRaw(t, x), out.KnownAt)
		if err != nil {
			t.Fatal(err)
		}
		batches = append(batches, b)
	}
	q := perimeter.Query{Query: inventory.Query{TenantID: f.Policy.TenantID, Region: f.Policy.Region, Scope: f.Inventory.Scope, At: out.At}, KnownAt: out.KnownAt, MaxAge: 24 * time.Hour}
	native, err := perimeter.Discover(q, f.Policy, batches)
	if err != nil || !reflect.DeepEqual(native, out.Perimeter) {
		t.Fatalf("perimeter differs from direct snapshot %v", err)
	}
	for i, s := range out.Sources {
		if s.Cursor != batches[i+1].Run.Cursor || s.FactsDigest != batches[i+1].Run.InputDigest {
			t.Fatal("reassembled facts or cursor differ from native import")
		}
	}
	if len(out.Leads) != 1 || out.Leads[0].EndpointID != "candidate-mcp" || out.Leads[0].Owner != "asset-team" || out.Leads[0].Provider != "external-assurance" {
		t.Fatalf("independent lead %+v", out.Leads)
	}
	if len(out.Routes) != 5 {
		t.Fatal("lost registered routes")
	}
	for _, r := range out.Routes {
		if r.Owner != "team-"+r.EndpointID {
			t.Fatal("owner did not come from inventory")
		}
		if r.EndpointID == "unobserved-mcp" && r.Assignee != "external-assurance" || r.EndpointID != "unobserved-mcp" && r.Assignee != r.Owner {
			t.Fatalf("incorrect next assignee %+v", r)
		}
	}
	if !reflect.DeepEqual(out, project(t, "reordered")) {
		t.Fatal("page order changed projection")
	}
	duplicate := project(t, "duplicate")
	if duplicate.Summary.Duplicates != 1 {
		t.Fatal("retry not counted")
	}
	duplicate.Summary.Duplicates = 0
	if !reflect.DeepEqual(out, duplicate) {
		t.Fatal("duplicate changed projection")
	}
}

func TestNoStaleEvidence(t *testing.T) {
	for _, tc := range []struct {
		name, state, cursor, gap string
		stale, pending           int
	}{
		{"missing-page", "pending", "", "missing_pages", 0, 1},
		{"interrupted", "pending", "external-c1", "missing_pages", 5, 1},
		{"missing-window", "stale", "external-c1", "missing_window", 10, 4},
		{"cursor-conflict", "conflict", "external-c1", "cursor_conflict", 5, 2},
		{"revoked", "unauthorized", "", "grant_not_active", 0, 0},
		{"stale", "stale", "external-c1", "missing_window", 10, 0},
		{"reused-provenance", "conflict", "", "reused_provenance", 0, 3},
		{"status", "missing", "", "missing_window", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := project(t, tc.name)
			s := out.Sources[1]
			if s.State != tc.state || s.Cursor != tc.cursor || out.Summary.Stale != tc.stale || out.Summary.PendingPages != tc.pending ||
				!slices.ContainsFunc(out.Gaps, func(g Gap) bool { return g.Reason == tc.gap }) {
				t.Fatalf("source %+v summary %+v gaps %+v", s, out.Summary, out.Gaps)
			}
			if out.State == "complete" || (out.State == "blocked") != (tc.name == "revoked") ||
				len(out.Leads) > 0 || out.Summary.Confirmed+out.Summary.Expected > 0 || out.Summary.NeedsEvidence != 5 || out.Summary.Usable+out.Summary.Outstanding != 10 {
				t.Fatalf("unsupported conclusions %+v", out.Summary)
			}
			for _, f := range out.Perimeter.Findings {
				if f.External != nil || f.Decision != "needs_evidence" || !f.ConsistentDecision() {
					t.Fatal("accepted stale or missing evidence")
				}
			}
			if tc.gap == "missing_pages" && !slices.Equal(out.Gaps[0].MissingPages, []int{1}) {
				t.Fatal("missing page not identified")
			}
		})
	}
}

func TestCorrectionCutoffs(t *testing.T) {
	before := project(t, "before-correction")
	after := project(t, "corrected")
	if !reflect.DeepEqual(before, project(t, "default")) || !before.At.Equal(after.At) || !before.KnownAt.Before(after.KnownAt) ||
		before.Sources[1].Cursor != after.Sources[1].Cursor || before.Sources[1].FactsDigest == after.Sources[1].FactsDigest ||
		after.Summary.Confirmed != 1 || after.Summary.Expected != 3 || after.Summary.NeedsEvidence != 1 {
		t.Fatalf("incorrect correction %+v", after.Summary)
	}
	partial, err := scenario("corrected")
	if err != nil {
		t.Fatal(err)
	}
	partial.Pages = partial.Pages[:5]
	p, err := Evaluate(mustRaw(t, partial))
	if err != nil || p.Summary.NeedsEvidence != 5 || p.Sources[1].FactsDigest != before.Sources[1].FactsDigest || len(p.Leads) > 0 {
		t.Fatalf("correction promoted before completion %v %+v", err, p.Summary)
	}
	revoked, err := scenario("revoked")
	if err != nil {
		t.Fatal(err)
	}
	revoked.KnownAt = before.KnownAt
	prior, err := Evaluate(mustRaw(t, revoked))
	if err != nil || !reflect.DeepEqual(prior, before) {
		t.Fatalf("future revocation leaked into past %v", err)
	}
	if !reflect.DeepEqual(project(t, "complete"), project(t, "resume")) {
		t.Fatal("restored second window differs")
	}
}

func TestExactInputs(t *testing.T) {
	for _, field := range []string{"tenant_id", "region", "environment", "connector", "binding_id", "endpoint_id", "route_ref", "source_id", "authority_ref", "grant_ref", "observed_at", "event_id"} {
		t.Run(field, func(t *testing.T) {
			raw := strings.ReplaceAll(string(Sample()), "\""+field+"\"", "\""+strings.ToUpper(field)+"\"")
			if _, err := Evaluate([]byte(raw)); err == nil {
				t.Fatal("accepted field alias")
			}
		})
	}
}
