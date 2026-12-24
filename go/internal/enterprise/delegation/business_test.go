package delegation

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestTracesNeverProveCompletion(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func(*Document)
	}{
		{"no business source", "receipt_missing", func(d *Document) { d.Receipts = nil }},
		{"wrong authority", "receipt_source_mismatch", func(d *Document) { d.Receipts[0].SourceID = "source-tool" }},
		{"shared authority", "receipt_source_not_independent", func(d *Document) { d.Sources[3].AuthorityRef = "RUNTIME-TEAM" }},
		{"incomplete source", "receipt_source_incomplete", func(d *Document) { d.Sources[3].Complete = false }},
		{"missing call", "call_missing", func(d *Document) { d.Calls = d.Calls[1:] }},
		{"unregistered call", "call_source_mismatch", func(d *Document) { d.Calls[0].SourceID = "unregistered" }},
		{"missing actor", "call_binding_incomplete", func(d *Document) { d.Calls[0].Actor = "" }},
		{"receipt too early", "receipt_predates_call", func(d *Document) { d.Receipts[0].At = d.Calls[0].At.Add(-time.Second) }},
		{"receipt delayed", "receipt_missing", func(d *Document) { d.Receipts[0].KnownAt = d.KnownAt.Add(time.Second) }},
		{"no identity", "receipt_binding_mismatch", func(d *Document) { d.Receipts[0].Actor = "" }},
		{"wrong task", "receipt_binding_mismatch", func(d *Document) { d.Receipts[0].TaskID = "other" }},
		{"wrong grant", "receipt_binding_mismatch", func(d *Document) { d.Receipts[0].GrantID = "other" }},
		{"wrong operation", "receipt_binding_mismatch", func(d *Document) { d.Receipts[0].OperationID = "other" }},
		{"wrong tool", "receipt_binding_mismatch", func(d *Document) { d.Receipts[0].Tool = "other" }},
		{"wrong target", "receipt_binding_mismatch", func(d *Document) { d.Receipts[0].Target = "other" }},
		{"wrong data", "receipt_binding_mismatch", func(d *Document) { d.Receipts[0].DataClass = "other" }},
		{"wrong recipient", "receipt_binding_mismatch", func(d *Document) { d.Receipts[0].Destination = "other" }},
		{"copied evidence", "receipt_conflict", func(d *Document) { d.Receipts[0].EvidenceRef = d.Calls[0].EvidenceRef }},
		{"unknown outcome", "receipt_outcome_unknown", func(d *Document) { d.Receipts[0].Outcome = "pending" }},
		{"conflicting receipts", "receipt_conflict", func(d *Document) {
			other := d.Receipts[0]
			other.Outcome = "denied"
			other.ReceiptID = "denial"
			other.EvidenceRef = "independent-denial"
			d.Receipts = append(d.Receipts, other)
		}},
		{"same call with changed actor", "call_conflict", func(d *Document) {
			other := d.Calls[0]
			other.Actor = "unrelated"
			d.Calls = append(d.Calls, other)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := fixture(t)
			tc.change(&d)
			f := find(t, evaluate(t, d), "call-01")
			check(t, f, "needs_evidence", "unconfirmed", tc.reason)
			if f.ReceiptID != "" || len(f.ReceiptIDs) > 0 {
				t.Fatal("unverified receipt attributed to call")
			}
		})
	}
}

func TestReceiptIdentityAndActualEffects(t *testing.T) {
	d := fixture(t)
	first := d.Receipts[0]
	other := first
	other.EvidenceRef = "second-delivery"
	d.Receipts = append(d.Receipts, other)
	r := evaluate(t, d)
	check(t, find(t, r, "call-01"), "expected", "completed", "delegation_and_result_verified")
	if r.Summary.Effects != 7 {
		t.Fatal("redelivery inflated completed effects")
	}
	d.Receipts[len(d.Receipts)-1].ReceiptID = "distinct-effect"
	r = evaluate(t, d)
	check(t, find(t, r, "call-01"), "confirmed_risk", "completed", "multiple_effects_for_call")
	if r.Summary.Effects != 8 || r.Summary.Completed != 7 || len(find(t, r, "call-01").ReceiptIDs) != 2 {
		t.Fatal("actual duplicate effect was deduplicated")
	}
	d = fixture(t)
	d.Receipts[1].ReceiptID = first.ReceiptID
	r = evaluate(t, d)
	for _, id := range []string{"call-01", "call-02"} {
		check(t, find(t, r, id), "needs_evidence", "unconfirmed", "receipt_conflict")
	}
	slices.Reverse(d.Receipts)
	if !reflect.DeepEqual(r, evaluate(t, d)) {
		t.Fatal("conflicting receipt result depends on order")
	}
}

func TestTransferNeedsAnIndependentBoundOutcome(t *testing.T) {
	for _, tc := range []struct {
		name, reason string
		change       func(*Document)
	}{
		{"wrong task", "transfer_binding_mismatch", func(d *Document) { d.Transfers[0].TaskID = "another" }},
		{"wrong identity", "transfer_binding_mismatch", func(d *Document) { d.Transfers[0].Actor = "another" }},
		{"wrong target", "transfer_binding_mismatch", func(d *Document) { d.Transfers[0].Target = "another" }},
		{"wrong receipt", "transfer_binding_mismatch", func(d *Document) { d.Transfers[0].ReceiptID = "another" }},
		{"wrong source", "transfer_source_mismatch", func(d *Document) { d.Transfers[0].SourceID = "source-business" }},
		{"too early", "transfer_predates_effect", func(d *Document) { d.Transfers[0].At = d.Calls[1].At }},
		{"pending", "transfer_outcome_unknown", func(d *Document) { d.Transfers[0].Outcome = "pending" }},
		{"conflicting", "transfer_conflict", func(d *Document) {
			other := d.Transfers[0]
			other.TransferID = "another"
			other.EvidenceRef = "monitor-conflict"
			d.Transfers = append(d.Transfers, other)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := fixture(t)
			tc.change(&d)
			f := find(t, evaluate(t, d), "call-02")
			check(t, f, "needs_evidence", "completed", tc.reason)
			if f.Transfer != "unconfirmed" || f.ObservedDestination != "" {
				t.Fatal("unverified transfer attributed to an endpoint")
			}
		})
	}
	d := fixture(t)
	d.Transfers[0].Outcome = "blocked"
	if f := find(t, evaluate(t, d), "call-02"); f.Transfer != "blocked" || f.Effect != "completed" {
		t.Fatal("business success and actual movement were conflated")
	}
	d = fixture(t)
	d.Transfers[0].DataClass = "restricted"
	check(t, find(t, evaluate(t, d), "call-02"), "confirmed_risk", "completed", "transfer_class_mismatch")
	d = fixture(t)
	c := d.Calls[0]
	transfer := d.Transfers[0]
	transfer.Binding = c.Binding
	transfer.Tool, transfer.Target = c.Tool, c.Target
	transfer.ReceiptID = d.Receipts[0].ReceiptID
	d.Transfers[0] = transfer
	check(t, find(t, evaluate(t, d), "call-01"), "confirmed_risk", "completed", "unexpected_transfer")
}

func TestConfirmedScopeViolationDoesNotAssertEffect(t *testing.T) {
	d := fixture(t)
	d.Receipts = nil
	d.Transfers = nil
	r := evaluate(t, d)
	f := find(t, r, "call-03")
	check(t, f, "confirmed_risk", "unconfirmed", "outside_authorized_scope")
	if f.Transfer != "unconfirmed" || !slices.Contains(f.ReasonCodes, "receipt_missing") || r.Summary.Completed+r.Summary.Delivered != 0 {
		t.Fatal("unauthorized attempt became a completed action")
	}
}
