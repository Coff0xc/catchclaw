package impact

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
)

func reject(t *testing.T, raw []byte, a catalog.Report, d delegation.Report) {
	t.Helper()
	if r, err := Evaluate(raw, a, d); err == nil || r.Schema != "" || len(r.Links) > 0 || len(r.Agents) > 0 {
		t.Fatalf("expected rejection without partial output, got %+v", r)
	}
}

func TestInputLimitsAndValidation(t *testing.T) {
	a, d := exercise(t, "default").reports(t)
	for _, raw := range [][]byte{
		nil, []byte("null"), {0xff}, bytes.Repeat([]byte{' '}, (2<<20)+1), append(Sample(), Sample()...),
		bytes.Replace(Sample(), []byte(`"mode":`), []byte(`"mode":"synthetic","mode":`), 1),
		bytes.Replace(Sample(), []byte(`"mode":`), []byte(`"Mode":`), 1),
		bytes.Replace(Sample(), []byte(`"mode":`), []byte(`"unverified":true,"mode":`), 1),
	} {
		reject(t, raw, a, d)
	}
	for name, edit := range map[string]func(*Input){
		"schema":                      func(in *Input) { in.Schema = "other" },
		"data class":                  func(in *Input) { in.Mode = "external" },
		"bad window":                  func(in *Input) { in.Permit.ValidUntil = in.Permit.ValidFrom },
		"unknown provenance":          func(in *Input) { in.Permit.Authorization.AuthorityRef = "" },
		"bad revocation":              func(in *Input) { in.Permit.RevokedAt = in.At },
		"bad revocation knowledge":    func(in *Input) { in.Permit.RevocationKnownAt = in.At },
		"unknown mappings":            func(in *Input) { in.Mappings = nil },
		"too many changes":            func(in *Input) { in.Mappings = make([]Change, 1025) },
		"bad id":                      func(in *Input) { in.Mappings[0].ID = "bad id" },
		"zero revision":               func(in *Input) { in.Mappings[0].Revision = 0 },
		"unsupported change":          func(in *Input) { in.Mappings[0].Action = "remove" },
		"absent claim":                func(in *Input) { in.Mappings[0].Claim = nil },
		"withdraw with content":       func(in *Input) { in.Mappings[0].Action = "unbind" },
		"approval before observation": func(in *Input) { in.Mappings[0].KnownAt = in.Mappings[0].Claim.Call.At },
		"bad capability":              func(in *Input) { in.Mappings[0].Claim.Permission.Movement = "watched" },
		"bad result":                  func(in *Input) { in.Mappings[0].Claim.Receipt.Outcome = "success" },
		"bad movement":                func(in *Input) { in.Mappings[0].Claim.Transfer.Outcome = "success" },
		"receipt required":            func(in *Input) { in.Mappings[0].Claim.Receipt = nil },
		"bad observation":             func(in *Input) { in.Mappings[0].Claim.Transfer.EvidenceRef = "" },
	} {
		t.Run(name, func(t *testing.T) {
			in := exercise(t, "default").mapping
			edit(&in)
			reject(t, jsonOf(t, in), a, d)
		})
	}
}

func TestSnapshotsMustMatchScopeCutoffsAndIdentity(t *testing.T) {
	for name, edit := range map[string]func(*catalog.Report, *delegation.Report){
		"asset schema":            func(a *catalog.Report, _ *delegation.Report) { a.Schema = "other" },
		"asset mode":              func(a *catalog.Report, _ *delegation.Report) { a.Mode = "live" },
		"asset tenant":            func(a *catalog.Report, _ *delegation.Report) { a.TenantID = "other" },
		"asset region":            func(a *catalog.Report, _ *delegation.Report) { a.Region = "other" },
		"asset env":               func(a *catalog.Report, _ *delegation.Report) { a.Environment = "other" },
		"asset time":              func(a *catalog.Report, _ *delegation.Report) { a.At = a.At.Add(time.Nanosecond) },
		"asset knowledge":         func(a *catalog.Report, _ *delegation.Report) { a.KnownAt = a.KnownAt.Add(time.Nanosecond) },
		"asset id":                func(a *catalog.Report, _ *delegation.Report) { a.Assets = append(a.Assets, a.Assets[0]) },
		"asset source":            func(a *catalog.Report, _ *delegation.Report) { a.Sources = append(a.Sources, a.Sources[0]) },
		"ambiguous binding":       func(a *catalog.Report, _ *delegation.Report) { a.Bindings = append(a.Bindings, a.Bindings[0]) },
		"ambiguous relation":      func(a *catalog.Report, _ *delegation.Report) { a.Relations = append(a.Relations, a.Relations[0]) },
		"delegation schema":       func(_ *catalog.Report, d *delegation.Report) { d.Schema = "other" },
		"delegation mode":         func(_ *catalog.Report, d *delegation.Report) { d.DataClass = "live" },
		"delegation connector":    func(_ *catalog.Report, d *delegation.Report) { d.Connector = "other" },
		"delegation tenant":       func(_ *catalog.Report, d *delegation.Report) { d.TenantID = "other" },
		"delegation time":         func(_ *catalog.Report, d *delegation.Report) { d.At = d.At.Add(time.Nanosecond) },
		"delegation knowledge":    func(_ *catalog.Report, d *delegation.Report) { d.KnownAt = d.KnownAt.Add(time.Nanosecond) },
		"delegation nested scope": func(_ *catalog.Report, d *delegation.Report) { d.Sources[0].Scope.Environment = "other" },
		"delegation source":       func(_ *catalog.Report, d *delegation.Report) { d.Sources = append(d.Sources, d.Sources[0]) },
		"delegation finding":      func(_ *catalog.Report, d *delegation.Report) { d.Findings = append(d.Findings, d.Findings[0]) },
	} {
		t.Run(name, func(t *testing.T) {
			a, d := exercise(t, "default").reports(t)
			edit(&a, &d)
			reject(t, Sample(), a, d)
		})
	}
	a, err := catalog.Evaluate(catalog.Sample())
	if err != nil {
		t.Fatal(err)
	}
	d, err := delegation.Evaluate(delegation.Sample())
	if err != nil {
		t.Fatal(err)
	}
	reject(t, Sample(), a, d)
}

func TestMismatchedNormalizedCitation(t *testing.T) {
	for _, tc := range []struct{ ref, reason string }{
		{"tool-proof-0", "call_evidence_unverified"},
		{"ledger-proof-0", "receipt_unverified"},
		{"delivery-proof-0", "transfer_unverified"},
		{"proof-planner", "delegation_unverified"},
	} {
		a, d := exercise(t, "default").reports(t)
		for i, c := range d.Evidence {
			if c.EvidenceRef == tc.ref {
				d.Evidence[i].Digest = ""
			}
		}
		r, err := Evaluate(Sample(), a, d)
		if err != nil || r.Summary.Delivered != 0 {
			t.Fatal(tc, err, r.Summary)
		}
		expectGap(t, r, tc.reason)
	}
	a, d := exercise(t, "default").reports(t)
	s := d.Sources[0]
	for _, source := range d.Sources {
		if source.Role == "tool" {
			s = source
		}
	}
	s.SourceID = "mirror"
	d.Sources = append(d.Sources, s)
	r, err := Evaluate(Sample(), a, d)
	if err != nil || r.Summary.Linked != 0 {
		t.Fatal(err, r.Summary)
	}
	expectGap(t, r, "call_evidence_unverified")
}

func TestCurrentRevisionsAndReplayOrder(t *testing.T) {
	for _, name := range []string{"default", "unbound", "corrected", "before-correction"} {
		f := exercise(t, name)
		want := f.evaluate(t)
		f.mapping.Mappings = append(f.mapping.Mappings, f.mapping.Mappings...)
		slices.Reverse(f.mapping.Mappings)
		slices.Reverse(f.assets.Batches)
		slices.Reverse(f.events.Calls)
		slices.Reverse(f.events.Receipts)
		if got := f.evaluate(t); !bytes.Equal(jsonOf(t, want), jsonOf(t, got)) {
			t.Fatal("duplicate delivery or reordering changed projection", name, got)
		}
	}
	f := exercise(t, "default")
	replacement := f.mapping.Mappings[0]
	replacement.Revision++
	replacement.KnownAt = f.mapping.KnownAt
	replacement.EvidenceRef = "correction-1"
	claim := *replacement.Claim
	claim.Actor.BindingID = "withdrawn-generation"
	replacement.Claim = &claim
	f.mapping.Mappings = append(f.mapping.Mappings, replacement)
	if r := f.evaluate(t); len(r.Links) != 1 || r.Links[0].CallID != "call-1" {
		t.Fatal("stale revision survived", r)
	}
	f.mapping.KnownAt = f.mapping.KnownAt.Add(-time.Nanosecond)
	f.assets.KnownAt, f.events.KnownAt = f.mapping.KnownAt, f.mapping.KnownAt
	if r := f.evaluate(t); len(r.Links) != 2 {
		t.Fatal("future correction leaked", r)
	}
}

func TestMappingConflictsAreNotResolvedByArrivalOrder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*Change, *fixture)
	}{
		{"different content same revision", func(c *Change, _ *fixture) { c.EvidenceRef = "other" }},
		{"duplicate operation", func(c *Change, _ *fixture) { c.ID = "other"; c.EvidenceRef = "different-ref" }},
		{"non-monotonic knowledge", func(c *Change, _ *fixture) {
			c.EvidenceRef = "other"
			c.Revision++
			c.KnownAt = c.KnownAt.Add(-time.Second)
		}},
		{"reused approval", func(c *Change, _ *fixture) { c.Revision++; c.KnownAt = c.KnownAt.Add(time.Second) }},
		{"approval as permit", func(c *Change, f *fixture) { f.mapping.Permit.EvidenceRef = c.EvidenceRef }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := exercise(t, "default")
			c := f.mapping.Mappings[0]
			tc.mutate(&c, &f)
			f.mapping.Mappings = append(f.mapping.Mappings, c)
			got := f.evaluate(t)
			expectGap(t, got, "mapping_conflict")
			if len(got.Links) != 1 || got.Links[0].CallID != "call-1" {
				t.Fatal(got)
			}
			slices.Reverse(f.mapping.Mappings)
			if other := f.evaluate(t); !bytes.Equal(jsonOf(t, got), jsonOf(t, other)) {
				t.Fatal("conflict depends on order")
			}
		})
	}
}
