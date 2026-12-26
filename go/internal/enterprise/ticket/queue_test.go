package ticket

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func queueMaterial(t *testing.T, x fixture) (Directory, QueueApproval) {
	t.Helper()
	target := x.Plan.Targets[0]
	d := Directory{Scope: x.Scope, Requester: "requester", Approver: "independent-reviewer", Approvals: map[string]string{},
		Routes: []Route{{DeploymentID: target.DeploymentID, BindingID: target.BindingID, Owner: target.OwnerRef, Backup: "duty-office"}}}
	p, err := PrepareInput(encode(t, x.Input), x.report(t), d)
	if err != nil {
		t.Fatal(err)
	}
	a := QueueApproval{Schema: ApprovalSchema, ID: "authorization-1", Scope: d.Scope, Binding: x.Permit.Binding,
		Requester: d.Requester, Approver: d.Approver, IssuedAt: at(43), Until: at(50), Assignments: []Assignment{p.items[0].Assignment}}
	registerGrant(t, d, a)
	return d, a
}

func registerGrant(t *testing.T, d Directory, a QueueApproval) {
	t.Helper()
	digest, err := evidence.HashValue(a)
	if err != nil {
		t.Fatal(err)
	}
	d.Approvals[a.ID] = digest
}

func testQueue(t *testing.T, x fixture, d Directory) (*Queue, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ticket")
	q, err := CreateQueue(dir, d)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := q.Close(); err != nil {
			t.Error(err)
		}
	})
	if err := q.Prepare(at(42), encode(t, x.Input), x.report(t), 1); err != nil {
		t.Fatal(err)
	}
	return q, dir
}

func queueView(t *testing.T, q *Queue) QueueView {
	t.Helper()
	v, err := q.View()
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestQueueApprovalValidationEvenForRegisteredRecords(t *testing.T) {
	x := example()
	for name, mutate := range map[string]func(*QueueApproval){
		"self":                  func(a *QueueApproval) { a.Requester = a.Approver },
		"unregistered-reviewer": func(a *QueueApproval) { a.Approver = "other" },
		"tenant":                func(a *QueueApproval) { a.Scope.TenantID = "other" },
		"site":                  func(a *QueueApproval) { a.Binding.SiteRef = "other" },
		"plan":                  func(a *QueueApproval) { a.Binding.PlanRef = evidence.HashBytes([]byte("other")) },
		"owner":                 func(a *QueueApproval) { a.Assignments[0].Owner = "other" },
		"backup":                func(a *QueueApproval) { a.Assignments[0].Backup = "other" },
		"evidence":              func(a *QueueApproval) { a.Assignments[0].CaseDigest = evidence.HashBytes([]byte("other")) },
		"binding":               func(a *QueueApproval) { a.Assignments[0].BindingID = "other" },
		"deployment":            func(a *QueueApproval) { a.Assignments[0].DeploymentID = "other" },
		"round":                 func(a *QueueApproval) { a.Assignments[0].Round++ },
		"not-yet-issued":        func(a *QueueApproval) { a.IssuedAt = at(47) },
		"before-proof":          func(a *QueueApproval) { a.IssuedAt = at(30) },
		"expired":               func(a *QueueApproval) { a.Until = at(44) },
		"expanded":              func(a *QueueApproval) { a.Until = at(61) },
		"repeated-line":         func(a *QueueApproval) { a.Assignments = append(a.Assignments, a.Assignments[0]) },
		"partial-batch": func(a *QueueApproval) {
			other := a.Assignments[0]
			other.ItemID = "missing"
			a.Assignments = append(a.Assignments, other)
		},
	} {
		t.Run(name, func(t *testing.T) {
			d, a := queueMaterial(t, x)
			mutate(&a)
			registerGrant(t, d, a)
			q, _ := testQueue(t, x, d)
			before := queueView(t, q)
			if err := q.Approve(at(44), a); err == nil || !reflect.DeepEqual(queueView(t, q), before) {
				t.Fatal("incorrect approval changed queue")
			}
		})
	}
	d, a := queueMaterial(t, x)
	q, _ := testQueue(t, x, d)
	a.Until = at(51)
	if err := q.Approve(at(44), a); err == nil {
		t.Fatal("extended a registered approval")
	}
	if err := q.Control(at(44), "revoke", a.ID); err != nil {
		t.Fatal(err)
	}
	a.Until = at(50)
	if err := q.Approve(at(45), a); err == nil {
		t.Fatal("resurrected a withdrawn approval")
	}
	if _, err := ParseQueueApproval(append(encode(t, a), []byte("{}")...)); err == nil {
		t.Fatal("accepted trailing document")
	}
}

func TestQueueConcurrentDeliveryAndReceiverPrivacy(t *testing.T) {
	x := example()
	d, a := queueMaterial(t, x)
	q, _ := testQueue(t, x, d)
	if err := q.Approve(at(43), a); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	errs := make(chan error, 12)
	for i := range cap(errs) {
		go func() {
			request := "send-1"
			if i%2 != 0 {
				request = "send-2"
			}
			errs <- q.Send(at(44), request, 1, "")
		}()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	v := queueView(t, q)
	if v.Transfers != 1 || v.Recorded != 1 || len(v.Outbox) != 1 || len(v.Approvals) != 1 {
		t.Fatal("duplicate transfer")
	}
	h := v.Outbox[0]
	_, r, err := q.load()
	if err != nil {
		t.Fatal(err)
	}
	for range cap(errs) {
		go func() { errs <- acceptMessage(q.receiver, r.Instance, h.Message, at(45)) }()
	}
	for range cap(errs) {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	if !reflect.DeepEqual(queueView(t, q), v) {
		t.Fatal("receiver retry changed receipt")
	}
	changed := h.Message
	changed.Recipient = "someone-else"
	if err := acceptMessage(q.receiver, r.Instance, changed, at(45)); err == nil {
		t.Fatal("receiver reassigned a known transfer")
	}
	body := encode(t, r)
	for _, field := range []string{x.fact.CaseID, x.fact.CaseDigest, x.fact.DeploymentID, x.Permit.PlanRef, x.fact.BindingID, a.ID, a.Approver, a.Requester, "workbench", "receipt_token"} {
		if bytes.Contains(body, []byte(field)) {
			t.Fatalf("receiver included %q", field)
		}
	}
	if err := q.Callback(at(44), h.ID, h.Recipient, "absent"); err != nil {
		t.Fatal(err)
	}
	if err := q.Send(at(44), "backup", 1, ""); err != nil {
		t.Fatal(err)
	}
	v = queueView(t, q)
	if v.Transfers != 2 || v.Recorded != 2 || v.Outbox[1].Recipient != a.Assignments[0].Backup {
		t.Fatal("absence did not reach the registered backup")
	}
	t.Logf("12 sends + 12 receiver retries = 1 transfer, then 1 backup after absence in %s", time.Since(start))
}

func TestQueuePlanReplacementFencesAnInterruptedBatch(t *testing.T) {
	x, y := example(), example()
	y.policy.Plan.Revision++
	y.Plan.Revision++
	b := y.policy.binding()
	y.Permit.Binding, y.Readback.Binding, y.History.Binding = b, b, b
	for i := range y.Deliveries {
		y.Deliveries[i].Event.Data.Binding = b
	}
	d, first := queueMaterial(t, x)
	_, second := queueMaterial(t, y)
	second.ID = "authorization-2"
	registerGrant(t, d, second)
	q, _ := testQueue(t, x, d)
	if err := q.Approve(at(43), first); err != nil {
		t.Fatal(err)
	}
	if err := q.Send(at(44), "old", 1, "before"); err != nil {
		t.Fatal(err)
	}
	if err := q.Prepare(at(45), encode(t, y.Input), y.report(t), 1); err != nil {
		t.Fatal(err)
	}
	if err := q.Send(at(45), "old", 1, ""); err != nil {
		t.Fatal(err)
	}
	if err := q.Approve(at(45), first); err == nil {
		t.Fatal("stale approval")
	}
	if err := q.Approve(at(45), second); err != nil {
		t.Fatal(err)
	}
	if err := q.Send(at(45), "new", 1, ""); err != nil {
		t.Fatal(err)
	}
	v := queueView(t, q)
	if v.Transfers != 1 || len(v.Outbox) != 2 || v.Outbox[0].ReceiptID != "" || v.Items[0].Status != "superseded" ||
		v.Items[1].PlanRevision != 2 || v.Items[1].Review.CaseDigest != v.Items[0].Review.CaseDigest {
		t.Fatal("wrong replacement history")
	}
}

func TestQueueReconcileBeforeWithdrawal(t *testing.T) {
	for _, action := range []string{"rollback", "revoke"} {
		t.Run(action, func(t *testing.T) {
			x := example()
			d, a := queueMaterial(t, x)
			q, _ := testQueue(t, x, d)
			if err := q.Approve(at(43), a); err != nil {
				t.Fatal(err)
			}
			if err := q.Send(at(44), "one", 1, "after"); err != nil {
				t.Fatal(err)
			}
			before := queueView(t, q)
			if before.Transfers != 1 || before.Recorded != 0 {
				t.Fatal("lost response was not simulated")
			}
			id := ""
			if action == "revoke" {
				id = a.ID
			}
			if err := q.Control(at(45), action, id); err != nil {
				t.Fatal(err)
			}
			v := queueView(t, q)
			if v.Transfers != 1 || v.Recorded != 1 || v.Outbox[0].ReceiptID == "" || !v.Outbox[0].ReceivedAt.Equal(at(44)) || !reflect.DeepEqual(v.Items[0].Review, before.Items[0].Review) {
				t.Fatal("withdrawal lost a prior receipt or rewrote a review")
			}
			if action == "revoke" && (v.Items[0].Status != "revoked" || !v.Approvals[0].RevokedAt.Equal(at(45))) {
				t.Fatal("missing approval withdrawal")
			}
			if err := q.Callback(at(45), v.Outbox[0].ID, v.Outbox[0].Recipient, "reject"); err == nil {
				t.Fatal("withdrawn item assigned to backup")
			}
		})
	}
}

func TestQueueConsistencyAndRollback(t *testing.T) {
	for _, fault := range []string{"sender-rewind", "lost-receipt", "missing-receiver", "damaged-sender", "wrong-receiver", "retire-pending"} {
		t.Run(fault, func(t *testing.T) {
			x := example()
			d, a := queueMaterial(t, x)
			q, dir := testQueue(t, x, d)
			if err := q.Approve(at(43), a); err != nil {
				t.Fatal(err)
			}
			prior, receiver, err := q.load()
			if err != nil {
				t.Fatal(err)
			}
			if fault == "retire-pending" {
				if err := q.Send(at(44), "send", 1, "before"); err != nil {
					t.Fatal(err)
				}
				if err := q.Control(at(44), "rollback", ""); err != nil {
					t.Fatal(err)
				}
				if err := q.Send(at(45), "send", 1, ""); !errors.Is(err, errInactive) {
					t.Fatal("retired intent delivered")
				}
				if v := queueView(t, q); v.Transfers != 0 || v.Items[0].Status != "withdrawn" || !v.Retired {
					t.Fatal("lost retirement evidence")
				}
				return
			}
			if err := q.Send(at(44), "send", 1, ""); err != nil {
				t.Fatal(err)
			}
			switch fault {
			case "sender-rewind":
				err = putQueue(q.local, queueSchema, prior, false)
			case "lost-receipt":
				err = putQueue(q.receiver, receiverSchema, receiver, false)
			case "wrong-receiver":
				receiver.Instance = "wrong"
				err = putQueue(q.receiver, receiverSchema, receiver, false)
			case "damaged-sender":
				err = q.local.Update(func(tx *bolt.Tx) error { return tx.Bucket([]byte(queueSchema)).Delete([]byte("checksum")) })
			}
			if err != nil {
				t.Fatal(err)
			}
			if err = q.Close(); err != nil {
				t.Fatal(err)
			}
			if fault == "missing-receiver" {
				if err = os.Remove(filepath.Join(dir, "receiver.db")); err != nil {
					t.Fatal(err)
				}
			}
			if opened, err := OpenQueue(dir); err == nil {
				_ = opened.Close()
				t.Fatal("resumed damaged exercise")
			}
			if made, err := CreateQueue(dir, d); err == nil {
				_ = made.Close()
				t.Fatal("recreated existing exercise")
			}
		})
	}
}
