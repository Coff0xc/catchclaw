package supply

import (
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

func TestPendingReviewStillValidatesKnowledgeCutoffs(t *testing.T) {
	data, err := os.ReadFile("../workbench/sample/supply-recurrence.json")
	if err != nil {
		t.Fatal(err)
	}
	var example Verification
	if err := json.Unmarshal(data, &example); err != nil || example.FollowUp == nil {
		t.Fatalf("example: %v", err)
	}
	c := example.Change
	p := ingest.Policy{TenantID: c.TenantID, Region: c.Region, DataClass: "synthetic", Purpose: "risk_assessment"}
	scope := inventory.Query{TenantID: c.TenantID, Region: c.Region, Scope: c.Scope, At: example.Readback.At}
	q := Query{Query: sourceview.Query{Query: scope, MaxAge: time.Hour}, SupplySlot: c.SupplySlot, AdvisoryID: c.AdvisoryID}
	points := sourceview.Checkpoints{BeforeAt: example.Baseline.At, FollowAt: example.FollowUp.At}
	v, err := Verify(q, points, c, p, nil)
	if err != nil || v.Decision != "needs_evidence" || v.CloseRecommended || v.FollowUp != nil {
		t.Fatalf("missing evidence: %v %s", err, v.Decision)
	}
	points.FollowKnownAt = points.FollowAt.Add(-time.Nanosecond)
	if _, err := Verify(q, points, c, p, nil); err == nil {
		t.Error("accepted knowledge before follow-up")
	}
	points.FollowKnownAt = time.Time{}
	q.KnownAt = points.FollowAt.Add(time.Minute)
	if _, err := Verify(q, points, c, p, nil); err == nil {
		t.Error("implicit follow-up knowledge moved backwards")
	}
	points.FollowKnownAt = q.KnownAt
	points.BeforeKnownAt = c.AppliedAt
	if v, err := Verify(q, points, c, p, nil); err != nil || v.CloseRecommended {
		t.Fatalf("ordered explicit cutoffs: %v", err)
	}
	points.BeforeKnownAt = c.AppliedAt.Add(time.Nanosecond)
	if _, err := Verify(q, points, c, p, nil); err == nil {
		t.Error("accepted hindsight in baseline")
	}
}
