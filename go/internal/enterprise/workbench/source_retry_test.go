package workbench

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
)

func TestContradictoryReceiptsCannotRecommendClosure(t *testing.T) {
	h := InteractiveHandler(localHost)
	files := testSamples(t)
	if r := request(h, "POST", "/api/reports", files[1], files[5]); r.Code != 200 {
		t.Fatal(r.Body)
	}
	for _, tc := range []struct {
		subject, pass, fail string
		report              int
	}{
		{"support-mcp", "allowed", "denied", 3},
		{"mcp-live", "passed", "failed", 7},
	} {
		t.Run(tc.subject, func(t *testing.T) {
			id := sampleCaseID(t, tc.subject)
			c := getCase(t, h, id).Case
			in, ok := sampleInput(c)
			if !ok {
				t.Fatal("missing material")
			}
			p, batches, err := in.normalize(c)
			if err != nil {
				t.Fatal(err)
			}
			n := slices.IndexFunc(batches, func(b ingest.Batch) bool { return b.Run.SourceID == "business" })
			if n < 0 {
				t.Fatal("business evidence missing")
			}
			route, err := p.Authorize("business", p.Region)
			if err != nil {
				t.Fatal(err)
			}
			raw := in.Exports[n]
			changed := bytes.ReplaceAll(raw, []byte(tc.pass), []byte(tc.fail))
			normalize := func(data []byte) ingest.Batch {
				t.Helper()
				b, err := ingest.Normalize(route, data, in.At.Add(time.Hour))
				if err != nil {
					t.Fatal(err)
				}
				return b
			}
			good, bad := normalize(raw), normalize(changed)
			if good.Run.RunID != bad.Run.RunID || good.Run.InputDigest == bad.Run.InputDigest {
				t.Fatal("expected same run, different export")
			}
			target, err := targetFor(c.Kind, in.Change)
			if err != nil {
				t.Fatal(err)
			}
			q := inventory.Query{TenantID: p.TenantID, Region: p.Region, Scope: c.Scope.Scope, At: in.At}
			points := sourceview.Checkpoints{BeforeAt: in.BeforeAt}
			age := time.Duration(in.MaxAgeMS) * time.Millisecond
			check := func(b []ingest.Batch, want, state string) []byte {
				t.Helper()
				var result any
				var decision, coverage string
				var closeRecommended, consistent bool
				if c.Kind == "ingress" {
					query := perimeter.Query{Query: q, MaxAge: age, Endpoint: c.Subject}
					v, err := perimeter.Verify(query, points, target.ingress, p, b)
					if err != nil {
						t.Fatal(err)
					}
					result, decision, coverage, closeRecommended, consistent = v, v.Decision, v.BusinessSource.State, v.CloseRecommended, v.ConsistentDecision()
				} else {
					query := supply.Query{Query: sourceview.Query{Query: q, MaxAge: age}, SupplySlot: target.dependency.SupplySlot, AdvisoryID: target.dependency.AdvisoryID}
					v, err := supply.Verify(query, points, target.dependency, p, b)
					if err != nil {
						t.Fatal(err)
					}
					result, decision, coverage, closeRecommended, consistent = v, v.Decision, v.Business.Coverage.State, v.CloseRecommended, v.ConsistentDecision()
				}
				if decision != want || coverage != state || closeRecommended != (want == "ready_to_close") || !consistent {
					t.Errorf("got %s %s close=%t consistent=%t, want %s %s", decision, coverage, closeRecommended, consistent, want, state)
				}
				data, err := json.Marshal(result)
				if err != nil {
					t.Fatal(err)
				}
				return append(data, '\n')
			}
			if !bytes.Equal(check(append(slices.Clone(batches), good), "ready_to_close", "reported"), files[tc.report].Raw) {
				t.Fatal("retry changed the original CLI report")
			}
			failed := slices.Clone(batches)
			failed[n] = bad
			check(failed, "failed", "reported")
			both := append(slices.Clone(batches), bad)
			first := check(both, "needs_evidence", "ambiguous_snapshot")
			slices.Reverse(both)
			if !bytes.Equal(first, check(both, "needs_evidence", "ambiguous_snapshot")) {
				t.Error("input order changed the review")
			}

			// A single HTTP submission must still have one export per run.
			url := "/api/cases/" + id
			before := request(h, "GET", url).Body.Bytes()
			for _, retry := range [][]byte{raw, changed} {
				dup := in
				dup.Exports = append(slices.Clone(in.Exports), retry)
				payload, err := json.Marshal(dup)
				if err != nil {
					t.Fatal(err)
				}
				if res := uploadReview(h, id, payload); res.Code != 400 || !bytes.Equal(before, request(h, "GET", url).Body.Bytes()) {
					t.Fatalf("rejected upload changed case or history: %d", res.Code)
				}
			}
		})
	}
}
