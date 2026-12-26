package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
)

func handoffFixture(t *testing.T, s session) ([]byte, func() ticket.LocalComparison) {
	t.Helper()
	exchange, current, err := localReview("default")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := ticket.OpenWorkspaceQueue(s.dir, exchange, current)
	if err != nil {
		t.Fatal(err)
	}
	initial, ref := reader.Compare(exchange, current)
	if initial.State != "matched" || ref == nil || len(ref.Items) != 3 {
		t.Fatal("missing trusted handoff", initial)
	}
	raw, err := json.MarshalIndent(ref, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return raw, func() ticket.LocalComparison {
		result, _ := reader.Compare(exchange, current)
		return result
	}
}

func prepareReference(t *testing.T, s session, raw []byte, second int, deny bool) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "ticket handoff.json")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	before := s.status()
	var output, diagnostics bytes.Buffer
	err := run(append(argsFor(s.dir, "prepare", second, "--limit 2"), "--handoff", file), &output, &diagnostics)
	if (err != nil) != deny || (output.Len() == 0) != deny || deny && !reflect.DeepEqual(before, s.status()) {
		t.Fatalf("handoff rejected=%t result=%v diagnostics=%s", deny, err, diagnostics.String())
	}
}

func TestWorkspaceHandoffRequiresTheCompleteRegisteredBatch(t *testing.T) {
	s := newSession(t, false)
	ref, inspect := handoffFixture(t, s)
	changed, _ := handoffFixture(t, newSession(t, false))
	var h ticket.WorkspaceHandoff
	if err := json.Unmarshal(ref, &h); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{
		nil, changed, bytes.Repeat([]byte(" "), ticket.MaxHandoffBytes+1),
		append(bytes.Clone(ref), []byte("{}")...),
		bytes.Replace(ref, []byte(`"queue_ref"`), []byte(`"queue_ref":"duplicate","queue_ref"`), 1),
		bytes.Replace(ref, []byte(`"mode"`), []byte(`"approval":"self","mode"`), 1),
		bytes.Replace(ref, []byte(`"mode"`), []byte(`"clock":"later","mode"`), 1),
		bytes.Replace(ref, []byte(h.ExchangeRef), []byte(h.QueueRef), 1),
		bytes.Replace(ref, []byte(h.Items[2]), []byte(h.Items[0]), 1),
	} {
		prepareReference(t, s, bad, 0, true)
	}
	s.deny("prepare", 0, "--handoff=")
	s.deny("prepare", 0, "--handoff testdata --scenario paired")
	s.deny("send", 0, "--handoff testdata/live.json")
	prepareReference(t, s, ref, 0, false)
	prepareReference(t, s, ref, 1, false)
	s.call("send", 2, "--request before-approval")
	if v := s.status(); len(v.Items) != 3 || v.Transfers != 0 || v.Recorded != 0 || v.Items[2].Status != "hold_evidence" ||
		v.Items[0].WorkspaceRef == "" || v.Items[0].WorkspaceRef != v.Items[2].WorkspaceRef {
		t.Fatal("changed disclosure, count or authorization")
	}
	if view := inspect(); view.Rows[0].State != "pending_approval" || view.Rows[1].State != "pending_approval" {
		t.Fatal(view)
	}
	s.call("prepare", 3, "--scenario rollback")
	prepareReference(t, s, ref, 4, true)
	if v := inspect(); v.State != "changed" || v.Rows[0].State != "superseded" {
		t.Fatal("old plan survived recurrence", v)
	}
}

func TestWorkspaceHandoffProofFollowsRecipientAndTime(t *testing.T) {
	s := newSession(t, false)
	ref, inspect := handoffFixture(t, s)
	prepareReference(t, s, ref, 0, false)
	s.call("approve", 10, "--approval testdata/secondary.json")
	s.call("send", 11, "--request first")
	first := s.status().Outbox[0]
	if row := inspect().Rows[1]; row.State != "delivered" || row.To != "owner" || row.Receipt != first.ReceiptID {
		t.Fatal("wrong owner delivery", row)
	}
	s.call("callback", 12, callback(first, "reject"))
	s.call("callback", 13, callback(first, "reject"))
	if row := inspect().Rows[1]; row.State != "approved" || row.Historical != 1 || row.Receipt != "" {
		t.Fatal("a prior receipt transferred to a new recipient", row)
	}
	s.call("send", 14, "--request fallback")
	backup := inspect().Rows[1]
	if backup.Receipt == "" || backup.Receipt == first.ReceiptID || backup.To != "backup" || backup.Historical != 1 {
		t.Fatal("duty queue did not receive its own receipt", backup)
	}
	s.call("pause", 15, "")
	prepareReference(t, s, ref, 16, true)
	if v := inspect(); v.State != "paused" || v.Rows[1].Receipt != "" || v.Rows[1].Historical != 2 {
		t.Fatal("pause bypass", v)
	}
	s.call("resume", 17, "")
	if after := inspect().Rows[1]; after != backup {
		t.Fatal("resume redelivered", after)
	}
	s.call("reconcile", 270, "")
	if row := inspect().Rows[1]; row.State != "expired" || row.Receipt != "" || row.Historical != 2 {
		t.Fatal("expired approval showed a current receipt", row)
	}
	s.call("rollback", 271, "")
	if result := inspect(); result.State != "retired" || s.status().Transfers != 2 {
		t.Fatal("retirement changed the receiver", result)
	}
}

func TestWorkspaceHandoffNeverAdoptsAnIndependentDelivery(t *testing.T) {
	s := newSession(t, false)
	ref, inspect := handoffFixture(t, s)
	s.call("prepare", 0, "--limit 2")
	s.call("approve", 10, "--approval testdata/live.json")
	s.call("send", 11, "--request separate")
	if v := inspect(); v.State != "changed" || v.Rows[0].State != "unlinked" || v.Rows[0].Receipt != "" {
		t.Fatal("standalone delivery borrowed by workbench", v)
	}
	prepareReference(t, s, ref, 12, true)
	if s.status().Transfers != 1 {
		t.Fatal("unexpected transfer")
	}
}
