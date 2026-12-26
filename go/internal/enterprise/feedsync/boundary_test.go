package feedsync

import (
	"bytes"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func TestRegistrationAndPageBoundaries(t *testing.T) {
	for name, change := range map[string]func(*Input){
		"envelope":             func(in *Input) { in.Scope.Region = "other" },
		"data":                 func(in *Input) { in.Pages[0].Page.Export.DataClass = "field" },
		"tenant":               func(in *Input) { in.Pages[0].Page.Export.TenantID = "other" },
		"region":               func(in *Input) { in.Pages[0].Page.Export.Region = "other" },
		"environment":          func(in *Input) { in.Pages[0].Page.Export.Scope.Environment = "other" },
		"connector":            func(in *Input) { in.Pages[0].Page.Export.Scope.Connector = "other" },
		"unregistered":         func(in *Input) { in.Pages[0].Page.Export.SourceID = "other" },
		"inventory-as-page":    func(in *Input) { in.Pages[0].Page.Export = in.Contract.Inventory },
		"cross-source":         func(in *Input) { in.Pages[0].Page.Export.SourceID = external },
		"authority":            func(in *Input) { in.Pages[0].Page.AuthorityRef = "other" },
		"grant":                func(in *Input) { in.Pages[0].Page.GrantRef = in.Pages[2].Page.GrantRef },
		"same-grant":           func(in *Input) { in.Contract.Grants[0].GrantRef = in.Contract.Grants[1].GrantRef },
		"same-provider":        func(in *Input) { in.Contract.Policy.Sources[1].AuthorityRef = "EXTERNAL-ASSURANCE" },
		"unlisted-candidate":   func(in *Input) { in.Contract.Grants[1].Bindings = in.Contract.Grants[1].Bindings[:5] },
		"bad-binding":          func(in *Input) { in.Contract.Grants[1].Bindings[1].BindingID = "other" },
		"bad-route":            func(in *Input) { in.Contract.Grants[1].Bindings[1].RouteRef = "other" },
		"bad-endpoint":         func(in *Input) { in.Contract.Grants[1].Bindings[1].EndpointID = "other" },
		"missing-asset":        func(in *Input) { in.Contract.Inventory.Records = in.Contract.Inventory.Records[:4] },
		"inventory-future":     func(in *Input) { in.Contract.InventoryKnownAt = in.KnownAt.Add(time.Second) },
		"malformed-revocation": func(in *Input) { in.Contract.Grants[0].Window.RevokedAt = in.At },
		"clock":                func(in *Input) { in.KnownAt = in.At.Add(-time.Second) },
		"receipt":              func(in *Input) { in.Pages[0].KnownAt = in.Contract.FirstStart.Add(-time.Second) },
		"schedule":             func(in *Input) { in.Contract.FirstEnd = in.Contract.FirstEnd.Add(time.Second) },
		"window":               func(in *Input) { in.Pages[0].Page.Export.StartedAt = in.Contract.FirstStart.Add(time.Second) },
		"no-cursor":            func(in *Input) { in.Pages[1].Page.Export.Cursor = "" },
		"no-provenance":        func(in *Input) { in.Pages[1].Page.ProvenanceRef = "" },
		"empty-ref":            func(in *Input) { in.Pages[1].Page.Export.BatchID = " " },
		"delta":                func(in *Input) { in.Pages[1].Page.Export.Mode = "delta" },
		"missing-pagination":   func(in *Input) { in.Pages[1].Page.Export.Page = ingest.Page{} },
		"excess-window-pages":  func(in *Input) { in.Pages[0].Page.Export.Page.Total = maxWindowPages + 1 },
		"excess-receipts":      func(in *Input) { in.Pages = slices.Repeat(in.Pages, maxPages/4+1) },
		"excess-records": func(in *Input) {
			in.Pages[0].Page.Export.Records = slices.Repeat(in.Pages[0].Page.Export.Records, maxRecords/2+1)
		},
		"excess-windows": func(in *Input) { in.At = in.At.Add(6 * time.Hour); in.KnownAt = in.At },
	} {
		t.Run(name, func(t *testing.T) {
			in := sampleInput(t, "default")
			change(&in)
			if _, err := Evaluate(mustRaw(t, in)); err == nil {
				t.Fatal("invalid boundary accepted")
			}
		})
	}
}

func TestConflictAndExpiry(t *testing.T) {
	for name, change := range map[string]func(*Input){
		"mismatched-revision": func(in *Input) { in.Pages[2].Page.Export.Revision = "other" },
		"cursor":              func(in *Input) { in.Pages[2].Page.Export.Cursor = "other" },
		"page-alias":          func(in *Input) { in.Pages[2].Page.Export.Page.Number = 2 },
		"same-event":          func(in *Input) { in.Pages[2].Page.Export.Records[0] = in.Pages[3].Page.Export.Records[0] },
		"first-predecessor":   func(in *Input) { in.Pages[2].Page.PreviousCursor = "other"; in.Pages[3].Page.PreviousCursor = "other" },
		"inactive-grant":      func(in *Input) { in.Contract.Grants[1].Window.ValidUntil = in.At },
		"unknown-grant":       func(in *Input) { in.Contract.Grants[1].Window.KnownAt = in.KnownAt.Add(time.Second) },
		"stale":               func(in *Input) { in.Contract.MaxAgeSeconds = 30 },
	} {
		t.Run(name, func(t *testing.T) {
			in := sampleInput(t, "default")
			change(&in)
			out, err := Evaluate(mustRaw(t, in))
			if err != nil || out.State == "complete" || len(out.Gaps) == 0 || out.Summary.NeedsEvidence != 5 || len(out.Leads) > 0 {
				t.Fatalf("unsupported evidence %v %+v", err, out.Summary)
			}
		})
	}
}

func TestWrongAndLateCorrection(t *testing.T) {
	first := project(t, "default")
	for name, change := range map[string]func(*Page){
		"unlinked":         func(p *Page) { p.Supersedes = "" },
		"different-cursor": func(p *Page) { p.Export.Cursor = "other" },
		"same-revision":    func(p *Page) { p.Export.Revision = "initial" },
		"same-batch":       func(p *Page) { p.Export.BatchID = "initial-external" },
	} {
		t.Run(name, func(t *testing.T) {
			in := sampleInput(t, "corrected")
			change(&in.Pages[4].Page)
			out, err := Evaluate(mustRaw(t, in))
			if err != nil || out.Sources[1].State != "conflict" || out.Sources[1].FactsDigest != first.Sources[1].FactsDigest ||
				out.Summary.NeedsEvidence != 5 || len(out.Leads) != 0 {
				t.Fatalf("unlinked correction promoted %v %+v", err, out.Summary)
			}
		})
	}
	late := sampleInput(t, "complete")
	correction := sampleInput(t, "corrected")
	late.KnownAt = late.KnownAt.Add(time.Minute)
	for _, item := range correction.Pages[4:] {
		item.KnownAt = late.KnownAt
		late.Pages = append(late.Pages, item)
	}
	out, err := Evaluate(mustRaw(t, late))
	complete := project(t, "complete")
	if err != nil || out.State != "complete" || out.Sources[1] != complete.Sources[1] ||
		out.Summary != complete.Summary {
		t.Fatalf("older correction displaced newer facts %v %+v", err, out.Summary)
	}
}

func TestPriorCorrectionDoesNotRewindCursor(t *testing.T) {
	in := sampleInput(t, "complete")
	complete := project(t, "complete")
	earlier := sampleInput(t, "corrected").Pages[4]
	in.KnownAt = in.KnownAt.Add(time.Minute)
	earlier.KnownAt = in.KnownAt
	in.Pages = append(in.Pages, earlier)
	out, err := Evaluate(mustRaw(t, in))
	if err != nil || out.State != "partial" || out.Summary.NeedsEvidence != 5 || out.Sources[1].Cursor != "external-c2" ||
		out.Sources[1].FactsDigest != complete.Sources[1].FactsDigest || out.Sources[1].PendingPages != 1 {
		t.Fatalf("partial correction rewound committed prefix %v %+v", err, out.Sources)
	}
}

func TestReusedEventProvenance(t *testing.T) {
	in := sampleInput(t, "complete")
	for i := 6; i < 8; i++ {
		x := &in.Pages[i].Page.Export
		x.Revision = "initial"
		for j, raw := range x.Records {
			x.Records[j] = bytes.Replace(raw, []byte("w2-external-"), []byte("external-"), 1)
		}
	}
	out, err := Evaluate(mustRaw(t, in))
	if err != nil || out.State != "partial" || out.Summary.NeedsEvidence != 5 || out.Sources[1].Cursor != "external-c1" ||
		len(out.Gaps) != 1 || out.Gaps[0].Reason != "reused_provenance" {
		t.Fatalf("reused native observation accepted %v %+v", err, out.Gaps)
	}
}

func TestConflictAfterCommittedFrame(t *testing.T) {
	path := t.TempDir()
	before := runOnce(t, path, "default")
	in := sampleInput(t, "default")
	p := in.Pages[2].Page
	p.ProvenanceRef = "new-reference"
	p.Export.Cursor = "unlinked"
	bad := Delivery{Schema: DeliverySchema, Mode: synthetic, Pages: []Page{p}}
	after, err := syncOnce(t, path, in, mustRaw(t, bad))
	if err != nil || after.Sources[1].State != "conflict" || after.Sources[1].Cursor != before.Sources[1].Cursor ||
		after.Sources[1].FactsDigest != before.Sources[1].FactsDigest || after.Summary.NeedsEvidence != 5 {
		t.Fatalf("conflict rewrote committed data %v %+v", err, after.Sources)
	}
}
