package ticket

import (
	"errors"
	"testing"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestWorkspaceQueueRequiresIndependentMatchingRecords(t *testing.T) {
	x := example()
	d, a := queueMaterial(t, x)
	q, _ := testQueue(t, x, d)
	if err := q.Approve(at(43), a); err != nil {
		t.Fatal(err)
	}
	if err := q.Send(at(44), "bound", 1, ""); err != nil {
		t.Fatal(err)
	}
	p, err := PrepareInput(encode(t, x.Input), x.report(t), d)
	if err != nil {
		t.Fatal(err)
	}
	expected := p.items[0]
	other := evidence.HashBytes([]byte("different"))
	for name, adjust := range map[string]func(*queueData, *receiverData){
		"matching":         func(*queueData, *receiverData) {},
		"missing_approval": func(s *queueData, _ *receiverData) { delete(s.Grants, a.ID) },
		"changed_approval": func(s *queueData, _ *receiverData) {
			g := s.Grants[a.ID]
			g.Approval.Approver = "substitute"
			s.Grants[a.ID] = g
		},
		"changed_registration":              func(s *queueData, _ *receiverData) { s.Directory.Approvals[a.ID] = other },
		"different_evidence":                func(s *queueData, _ *receiverData) { s.Items[0].Review.CaseDigest = other },
		"other_recipient":                   func(s *queueData, _ *receiverData) { s.Items[0].Recipient = "substitute" },
		"wrong_delivery":                    func(s *queueData, _ *receiverData) { s.Items[0].DeliveryID = other },
		"unknown_request":                   func(s *queueData, _ *receiverData) { delete(s.Requests, "bound") },
		"duplicate":                         func(s *queueData, _ *receiverData) { s.Outbox = append(s.Outbox, s.Outbox[0]) },
		"withdrawn_before_transfer":         func(s *queueData, _ *receiverData) { g := s.Grants[a.ID]; g.RevokedAt = at(43); s.Grants[a.ID] = g },
		"workbench_cannot_infer_acceptance": func(s *queueData, _ *receiverData) { s.Items[0].Status = "owner_accepted" },
		"unrecorded_reply":                  func(s *queueData, _ *receiverData) { s.Outbox[0].Reply = "reject" },
		"missing_receiver":                  func(s *queueData, r *receiverData) { delete(r.Receipts, s.Outbox[0].ID) },
		"wrong_time": func(s *queueData, r *receiverData) {
			h := s.Outbox[0]
			rec := r.Receipts[h.ID]
			rec.At = at(45)
			r.Receipts[h.ID] = rec
		},
		"changed_receipt_in_both_stores": func(s *queueData, r *receiverData) {
			h := &s.Outbox[0]
			h.ReceiptID = other
			rec := r.Receipts[h.ID]
			rec.ID = other
			r.Receipts[h.ID] = rec
		},
	} {
		t.Run(name, func(t *testing.T) {
			s, r, err := q.load()
			if err != nil {
				t.Fatal(err)
			}
			adjust(&s, &r)
			proof, err := s.transferProof(s.Items[0], expected, r)
			if name == "matching" {
				if err != nil || proof.Receipt == "" || proof.State != "delivered" {
					t.Fatal("real delivery unavailable", proof, err)
				}
			} else if !errors.Is(err, errQueueState) {
				t.Fatal("inconsistent records produced a receipt", proof, err)
			}
		})
	}
}
