package assetreview

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestLabeledEvidenceReview(t *testing.T) {
	type expectation struct {
		code, state string
	}
	// These labels describe the evidence condition in each independent row.
	// Missing or unresolved evidence remains a request for review.
	cases := []struct {
		name           string
		classification string
		ownerRef       string
		ownerStatus    string
		version        string
		lifecycle      string
		expected       []expectation
	}{
		{"complete ai", "ai", "owner-a", "active", "1", "active", nil},
		{"complete supporting", "supporting", "owner-b", "active", "2", "active", nil},
		{"non-ai version outside review", "non_ai", "owner-a", "active", "", "active", nil},
		{"unresolved kind", "unknown", "owner-a", "active", "", "active",
			[]expectation{{"classification_unresolved", "needs_evidence"}}},
		{"contradictory kind", "conflicting", "owner-a", "active", "", "active",
			[]expectation{{"classification_conflict", "review_required"}}},
		{"owner reference missing", "ai", "", "active", "1", "active",
			[]expectation{{"ownership_unresolved", "needs_evidence"}}},
		{"owner reported only", "ai", "owner-a", "reported", "1", "active",
			[]expectation{{"ownership_unresolved", "needs_evidence"}}},
		{"owner departed", "ai", "owner-a", "departed", "1", "active",
			[]expectation{{"ownership_unresolved", "needs_evidence"}}},
		{"owner status missing", "ai", "owner-a", "", "1", "active",
			[]expectation{{"ownership_unresolved", "needs_evidence"}}},
		{"owner status unknown", "ai", "owner-a", "unknown", "1", "active",
			[]expectation{{"ownership_unresolved", "needs_evidence"}}},
		{"AI version missing", "ai", "owner-a", "active", "", "active",
			[]expectation{{"version_unknown", "needs_evidence"}}},
		{"support component version missing", "supporting", "owner-a", "active", "", "active",
			[]expectation{{"version_unknown", "needs_evidence"}}},
		{"lifecycle unknown", "ai", "owner-a", "active", "1", "unknown",
			[]expectation{{"lifecycle_unknown", "needs_evidence"}}},
		{"lifecycle not supplied", "ai", "owner-a", "active", "1", "",
			[]expectation{{"lifecycle_unknown", "needs_evidence"}}},
		{"unresolved classification with missing metadata", "unknown", "", "unknown", "", "unknown",
			[]expectation{{"classification_unresolved", "needs_evidence"}, {"ownership_unresolved", "needs_evidence"}, {"lifecycle_unknown", "needs_evidence"}}},
		{"conflicting classification with missing metadata", "conflicting", "", "unknown", "", "unknown",
			[]expectation{{"classification_conflict", "review_required"}, {"ownership_unresolved", "needs_evidence"}, {"lifecycle_unknown", "needs_evidence"}}},
		{"known AI with missing metadata", "ai", "", "unknown", "", "unknown",
			[]expectation{{"ownership_unresolved", "needs_evidence"}, {"version_unknown", "needs_evidence"}, {"lifecycle_unknown", "needs_evidence"}}},
		{"retired AI with missing evidence", "ai", "", "unknown", "", "retired", nil},
		{"retired conflicting evidence", "conflicting", "", "unknown", "", "retired", nil},
		{"retired reported ownership", "supporting", "owner-a", "reported", "", "retired", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			asset := assetgraph.Asset{
				AssetID: evidence.HashBytes([]byte(c.name + "-asset")), ObservationID: evidence.HashBytes([]byte(c.name + "-observation")),
				Classification: c.classification, OwnerRef: c.ownerRef, OwnerStatus: c.ownerStatus, Version: c.version, Lifecycle: c.lifecycle,
			}
			items := Evaluate([]assetgraph.Asset{asset})
			if len(items) != len(c.expected) {
				t.Fatalf("review labels differ, expected %v, got %v", c.expected, items)
			}
			seen := map[string]bool{}
			for i, item := range items {
				expected := c.expected[i]
				if item.Code != expected.code || item.State != expected.state || item.AssetID != asset.AssetID ||
					item.ObservationID != asset.ObservationID || !evidence.IsHash(item.ID) || seen[item.ID] {
					t.Fatal("incorrect review code, identity, or observation evidence", item)
				}
				seen[item.ID] = true
			}
		})
	}
}

func TestStableIdentityAcrossEvidenceRepairAndRecurrence(t *testing.T) {
	asset := assetgraph.Asset{AssetID: evidence.HashBytes([]byte("stable asset")), ObservationID: evidence.HashBytes([]byte("initial")),
		Classification: "supporting", OwnerRef: "approved-owner", OwnerStatus: "active", Lifecycle: "active"}
	initial := Evaluate([]assetgraph.Asset{asset})
	if len(initial) != 1 || initial[0].Code != "version_unknown" {
		t.Fatal("expected first version evidence gap", initial)
	}
	initialID := evidence.HashBytes([]byte(RuleVersion + "\x00" + asset.AssetID + "\x00version_unknown"))
	if initial[0].ID != initialID {
		t.Fatal("legacy stable ID convention changed")
	}
	if repeated := Evaluate([]assetgraph.Asset{asset}); !reflect.DeepEqual(initial, repeated) {
		t.Fatal("identical evidence produced different findings")
	}
	asset.Version = "2.1"
	asset.ObservationID = evidence.HashBytes([]byte("version supplied"))
	if repaired := Evaluate([]assetgraph.Asset{asset}); len(repaired) != 0 {
		t.Fatal("repaired evidence remained unresolved")
	}
	asset.Version = ""
	asset.ObservationID = evidence.HashBytes([]byte("version omitted again"))
	recurrence := Evaluate([]assetgraph.Asset{asset})
	if len(recurrence) != 1 || recurrence[0].ID != initial[0].ID || recurrence[0].ObservationID == initial[0].ObservationID ||
		initial[0].ObservationID != evidence.HashBytes([]byte("initial")) {
		t.Fatal("recurrence lost stable ID or original observation evidence", recurrence)
	}
	other := asset
	other.AssetID = evidence.HashBytes([]byte("other asset"))
	multi := Evaluate([]assetgraph.Asset{asset, other})
	if len(multi) != 2 || multi[0].ID == multi[1].ID || multi[0].ID != initial[0].ID {
		t.Fatal("same review rule did not preserve distinct source-local asset identities")
	}
}

func TestRuleIdentityAndJSONContract(t *testing.T) {
	first := RuleDigest()
	if RuleVersion != "catchclaw.asset-evidence-review/v1" || !evidence.IsHash(first) || first != RuleDigest() {
		t.Fatal("unstable rule identity")
	}
	ready := Evaluate(nil)
	if raw, err := json.Marshal(ready); err != nil || string(raw) != "[]" {
		t.Fatal("empty review result changed", err, string(raw))
	}
	items := Evaluate([]assetgraph.Asset{{AssetID: "asset", ObservationID: "observation", Classification: "unknown", OwnerRef: "owner", OwnerStatus: "active", Lifecycle: "active"}})
	if len(items) != 1 {
		t.Fatal("classification review missing")
	}
	raw, err := json.Marshal(items[0])
	var fields map[string]string
	if err != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 5 || fields["asset_id"] != "asset" ||
		fields["finding_id"] != items[0].ID || fields["observation_id"] != "observation" ||
		fields["state"] != "needs_evidence" || fields["code"] != "classification_unresolved" {
		t.Fatal("review JSON contract changed", string(raw))
	}
}
