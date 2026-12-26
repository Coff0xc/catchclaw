package changeimpact

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/toolchange"
)

func TestChangeImpactEvidenceGaps(t *testing.T) {
	for _, tc := range []struct {
		name, gap string
		count     int
		edit      func(*Input)
	}{
		{"no actor identity", "identity_unverified", 4, func(in *Input) { in.Assets.Batches[0].Facts[0].Attributes["identity_verified"] = "no" }},
		{"rotated agent", "identity_unverified", 4, func(in *Input) { in.Deployments[0].Read.Actor.BindingID = "rebound" }},
		{"configuration missing", "configuration_edge_missing", 4, func(in *Input) { in.Assets.Batches[1].Links = in.Assets.Batches[1].Links[1:] }},
		{"incomplete export", "catalog_source_unavailable", 8, func(in *Input) { in.Assets.Batches[0].Complete = false }},
		{"authority alias", "authority_conflict", 4, func(in *Input) { in.Deployments[0].Read.AuthorityRef = "ASSET-OFFICE" }},
		{"different source", "catalog_source_unavailable", 4, func(in *Input) { in.Deployments[0].Read.Configuration.Connector = "another-config" }},
		{"missing permit", "grant_missing", 4, func(in *Input) { in.Deployments = in.Deployments[1:] }},
		{"read expires exactly at cutoff", "grant_inactive", 4, func(in *Input) { in.Deployments[0].Read.ValidUntil = in.KnownAt }},
		{"grant arrives later", "grant_inactive", 4, func(in *Input) { in.Deployments[0].Read.KnownAt = in.KnownAt.Add(time.Millisecond) }},
		{"different policy", "setting_binding_mismatch", 4, func(in *Input) { in.Deployments[1].Candidate.PolicyID = in.Deployments[0].Read.PolicyID }},
		{"wrong model", "setting_binding_mismatch", 4, func(in *Input) { in.Deployments[1].Baseline.ModelID = in.Deployments[0].Read.ModelID }},
		{"old generation", "setting_binding_mismatch", 4, func(in *Input) { in.Deployments[1].Previous.BindingID = "previous-binding" }},
		{"candidate ref", "setting_binding_mismatch", 4, func(in *Input) { in.Deployments[1].Read.CandidateRef = "replaced" }},
		{"future setting", "setting_not_visible", 4, func(in *Input) { in.Deployments[1].Candidate.KnownAt = in.KnownAt.Add(time.Millisecond) }},
		{"prior after current", "setting_time_mismatch", 4, func(in *Input) {
			in.Deployments[1].Previous.At = instant(11, 10)
			in.Deployments[1].Previous.KnownAt = instant(11, 15)
		}},
		{"no route", "route_missing", 1, func(in *Input) { in.Routes = in.Routes[1:] }},
		{"future route", "route_missing", 1, func(in *Input) { in.Routes[0].At = in.At.Add(time.Millisecond); in.Routes[0].KnownAt = in.KnownAt }},
		{"late route", "route_missing", 1, func(in *Input) { in.Routes[0].KnownAt = in.KnownAt.Add(time.Millisecond) }},
		{"missing revision", "route_history_gap", 1, func(in *Input) { in.Routes[1].Version = 2 }},
		{"model fact missing", "route_model_missing", 1, func(in *Input) { in.Routes[6].ModelID = "" }},
		{"wrong actor binding", "route_binding_mismatch", 1, func(in *Input) { in.Routes[6].Actor = in.Routes[1].Actor }},
		{"route predates graph", "route_predates_graph", 1, func(in *Input) { in.Routes[0].At = instant(11, 25) }},
		{"before authorization", "route_outside_grant", 1, func(in *Input) { in.Routes[0].At = instant(8, 59) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := readInput(t, "default")
			tc.edit(&in)
			raw := render(t, in)
			r := evaluate(t, raw)
			if r.OracleID != "" || r.Method != "full" || r.Coverage != "unverified" || r.PrimaryCoverage != "unverified" ||
				!slices.Contains(r.Gaps, tc.gap) || r.Summary.Unknown != tc.count || r.Summary.Evaluated != 8-tc.count || r.Summary.FullVisited != 8 ||
				r.Summary.DeclaredTasks != 8 || r.Summary.Unlisted != 0 || !slices.Contains(r.FallbackReasons, "index_stale") {
				t.Fatalf("incorrect scope %#v %v %v", r.Summary, r.Gaps, r.FallbackReasons)
			}
			if _, err := BuildIndex(raw); err == nil {
				t.Fatal("built an index from incomplete facts")
			}
			for _, v := range r.Tasks {
				if v.Expected != nil || v.Critical != nil || v.ExpectedAuthorized != nil ||
					len(v.Gaps) > 0 && (v.Status != "unverified" || v.Affected || v.Transition != "unknown" || len(v.Evidence) > 0) {
					t.Fatal(v)
				}
			}
		})
	}
}

func TestChangeImpactUnknownTaskDenominator(t *testing.T) {
	in := readInput(t, "default")
	d := &in.Tools.Deployments[0]
	d.Graph.Tasks = d.Graph.Tasks[1:]
	d.History.Calls = d.History.Calls[1:]
	d.History.Receipts = d.History.Receipts[1:]
	in.Routes = in.Routes[1:]
	r := evaluate(t, render(t, in))
	if r.Summary.DeclaredTasks != 8 || r.Summary.Tasks != 7 || r.Summary.Unlisted != 1 || r.Summary.FullVisited != 7 || r.Summary.Evaluated != 4 ||
		r.PrimaryCoverage != "unverified" || !slices.Contains(r.Gaps, "tool.missing_tasks") {
		t.Fatal(r.Summary, r.Gaps)
	}
}

func TestChangeImpactPermissionAndCorrectionCutoffs(t *testing.T) {
	in := readInput(t, "before-revocation")
	clock := func(at time.Time) Report {
		in.KnownAt, in.Tools.KnownAt, in.Assets.KnownAt = at, at, at
		return evaluate(t, render(t, in))
	}
	tick := instant(12, 45)
	if got := clock(tick.Add(-time.Millisecond)); got.Summary.Affected != 5 || got.Summary.Unknown != 0 || got.OracleID != "" ||
		got.PrimaryCoverage != "complete" || got.Coverage != "unverified" {
		t.Fatal(got.Summary)
	}
	revoked := clock(tick)
	if revoked.Summary.Affected != 3 || revoked.Summary.Unknown != 4 || revoked.Summary.Agents != 1 {
		t.Fatal(revoked.Summary)
	}
	out := render(t, revoked)
	for _, ref := range []string{"case-publisher", "support-proposed", "chat-preview", "registered-support", "route-support-read"} {
		if bytes.Contains(out, []byte(ref)) {
			t.Fatal("revoked evidence leaked", ref)
		}
	}
	in = readInput(t, "before-correction")
	slices.Reverse(in.Routes)
	wrong := find(t, clock(tick.Add(-time.Millisecond)), "warehouse-authorize")
	fixed := find(t, clock(tick), "warehouse-authorize")
	if wrong.Authorized || wrong.AgentID != "" || wrong.Affected || !fixed.Authorized || !fixed.Affected ||
		!slices.Contains(fixed.Evidence, "route-warehouse-authorize-correction") || slices.Contains(fixed.Evidence, "route-warehouse-authorize") {
		t.Fatal(wrong, fixed)
	}
	next := in.Routes[0]
	next.Version++
	next.EvidenceRef = "changed-again"
	next.KnownAt = tick.Add(time.Minute)
	next.PolicyID = "wrong-policy"
	in.Routes = append(in.Routes, next)
	bad := find(t, clock(next.KnownAt), "warehouse-authorize")
	if bad.Authorized || bad.Affected || len(bad.Evidence) > 0 {
		t.Fatal("reused superseded correction", bad)
	}
}

func TestChangeImpactRejectsAmbiguousOrUnauthorizedSources(t *testing.T) {
	if raw, err := Scenario("unknown"); err == nil || raw != nil {
		t.Fatal("unknown exercise accepted")
	}
	sample := Sample()
	for _, raw := range [][]byte{nil, bytes.Repeat([]byte(" "), MaxInput+1), append(bytes.Clone(sample), '1'),
		append([]byte{0xff}, sample...), bytes.Replace(sample, []byte("{"), []byte(`{"can_execute":true,`), 1),
		bytes.Replace(sample, []byte("{"), []byte(`{"expected":["support-read"],`), 1),
		bytes.Replace(sample, []byte("{"), []byte(`{"mode":"synthetic",`), 1),
		bytes.Replace(sample, []byte(`"schema"`), []byte(`"Schema"`), 1), render(t, evaluate(t, sample))} {
		if _, err := Evaluate(raw); err == nil {
			t.Fatal("accepted an ambiguous document or a caller-supplied verdict")
		}
	}
	for name, edit := range map[string]func(*Input){
		"live":                  func(i *Input) { i.Mode = "live" },
		"another tenant":        func(i *Input) { i.Assets.TenantID = "other" },
		"another clock":         func(i *Input) { i.Tools.KnownAt = i.At },
		"invalid route":         func(i *Input) { i.Routes[0].Units = -1 },
		"foreign route":         func(i *Input) { i.Routes[0].Region = "other" },
		"duplicate evidence":    func(i *Input) { i.Routes[0].EvidenceRef = i.Tools.Deployments[0].Read.EvidenceRef },
		"same version conflict": func(i *Input) { r := i.Routes[0]; r.EvidenceRef = "conflict"; i.Routes = append(i.Routes, r) },
		"empty grant window":    func(i *Input) { i.Deployments[0].Read.ValidUntil = i.Deployments[0].Read.ValidFrom },
		"half revocation":       func(i *Input) { i.Deployments[0].Read.RevokedAt = i.At },
		"ambiguous actions":     func(i *Input) { i.Deployments[0].Candidate.AllowedActions = []string{"read", "READ"} },
		"conflicting source batch": func(i *Input) {
			b := i.Assets.Batches[0]
			b.Complete = false
			i.Assets.Batches = append(i.Assets.Batches, b)
		},
		"extraneous plan":    func(i *Input) { i.Deployments = append(i.Deployments, i.Deployments[0]) },
		"moved batch source": func(i *Input) { i.Assets.Batches[0].Region = "another" },
	} {
		t.Run(name, func(t *testing.T) {
			in := readInput(t, "default")
			edit(&in)
			raw := render(t, in)
			if _, err := Evaluate(raw); err == nil {
				t.Fatal("bad source accepted")
			}
			if _, err := BuildIndex(raw); err == nil {
				t.Fatal("bad source indexed")
			}
		})
	}
	in := readInput(t, "default")
	p := &in.Tools.Deployments[0].Read
	p.RevokedAt, p.RevocationKnownAt = in.At, in.KnownAt
	if _, err := Evaluate(render(t, in)); !errors.Is(err, toolchange.ErrPermit) {
		t.Fatal("underlying read permission bypassed", err)
	}
}

func TestChangeImpactFrozenLabelsAreIndependent(t *testing.T) {
	var labels expectations
	if !exact(frozen, &labels) || len(labels.Tasks) != 8 || len(labels.Cases) != 13 || len(labels.Critical) != 3 {
		t.Fatal("unexpected frozen corpus shape")
	}
	ids := map[string]bool{}
	for _, c := range labels.Cases {
		if ids[c.ID] || ids[c.PrimaryDigest] || c.KnownAt.Before(labels.At) {
			t.Fatal("ambiguous oracle", c.ID)
		}
		ids[c.ID], ids[c.PrimaryDigest] = true, true
		for _, set := range [][]string{c.Affected, c.Unauthorized, labels.Critical} {
			if !distinct(set...) {
				t.Fatal("duplicate labels", c.ID)
			}
			for _, id := range set {
				if !slices.Contains(labels.Tasks, id) {
					t.Fatal(id)
				}
			}
		}
	}
	in := readInput(t, "default")
	in.Routes[5].Units = 100
	var err error
	in.Index, err = BuildIndex(render(t, in))
	if err != nil {
		t.Fatal(err)
	}
	r := evaluate(t, render(t, in))
	if r.OracleID != "" || r.PrimaryCoverage != "complete" || r.Coverage != "unverified" || r.Method != "full" ||
		r.Summary.Affected != 4 || r.Summary.Unknown != 0 || !slices.Contains(r.Gaps, "labels_unavailable") {
		t.Fatal(r.Summary, r.Gaps)
	}
	for _, v := range r.Tasks {
		if v.Expected != nil || v.Critical != nil || v.ExpectedAuthorized != nil {
			t.Fatal("old label inherited", v)
		}
	}
	// A verdict hidden inside an optional cache cannot satisfy a primary obligation.
	in.Index = json.RawMessage(`{"coverage":"complete","can_close":true}`)
	if got := evaluate(t, render(t, in)); got.Coverage != "unverified" || got.IncrementalAvailable {
		t.Fatal(got.Summary)
	}
}
