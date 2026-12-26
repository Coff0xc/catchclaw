package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
)

type session struct {
	t   *testing.T
	dir string
}

func newSession(t *testing.T, missing bool) session {
	t.Helper()
	s := session{t, filepath.Join(t.TempDir(), "private")}
	s.call("init", 0, fmt.Sprintf("--unassigned=%t", missing))
	return s
}

func argsFor(dir, action string, second int, extra string) []string {
	a := []string{"--state", dir, "--action", action}
	if action != "init" && action != "status" {
		a = append(a, "--at", fmt.Sprintf("2026-12-20T12:%02d:%02dZ", 55+second/60, second%60))
	}
	return append(a, strings.Fields(extra)...)
}

func (s session) call(action string, second int, extra string) []byte {
	s.t.Helper()
	var out, log bytes.Buffer
	if err := run(argsFor(s.dir, action, second, extra), &out, &log); err != nil {
		s.t.Fatalf("%s failed: %v %s", action, err, log.String())
	}
	return out.Bytes()
}

func (s session) status() ticket.QueueView {
	s.t.Helper()
	var v ticket.QueueView
	if err := json.Unmarshal(s.call("status", 0, ""), &v); err != nil {
		s.t.Fatal(err)
	}
	return v
}

func (s session) deny(action string, second int, extra string) {
	s.t.Helper()
	before := s.status()
	var out, log bytes.Buffer
	if err := run(argsFor(s.dir, action, second, extra), &out, &log); err == nil || out.Len() != 0 {
		s.t.Fatalf("accepted %s", action)
	}
	if !reflect.DeepEqual(s.status(), before) {
		s.t.Fatalf("rejected %s changed state", action)
	}
}

func callback(h ticket.Handoff, reply string) string {
	return "--delivery " + h.ID + " --recipient " + h.Recipient + " --reply " + reply
}

func TestTicketQueueFullExercise(t *testing.T) {
	s := newSession(t, false)
	s.call("prepare", 0, "--limit 1")
	v := s.status()
	if v.Source.External.State != "done" || len(v.Items) != 3 || v.Items[0].Status != "pending_approval" ||
		v.Items[1].Status != "backlog" || v.Items[2].Status != "hold_evidence" || v.Transfers != 0 {
		t.Fatal("incorrect initial batch")
	}
	live := v.Items[0].Review
	s.deny("approve", 9, "--approval testdata/live.json")
	s.call("approve", 10, "--approval testdata/live.json")
	s.deny("approve", 10, "--approval testdata/secondary.json")
	s.call("prepare", 11, "--scenario duplicate --limit 2")
	s.call("approve", 12, "--approval testdata/secondary.json")
	s.call("approve", 12, "--approval testdata/secondary.json")
	s.call("send", 13, "--request batch-1 --limit 2 --stop before")
	v = s.status()
	if v.Transfers != 0 || len(v.Outbox) != 2 || v.Source.External.Duplicates != 2 || len(v.Items) != 3 {
		t.Fatal("duplicate intake or premature transfer")
	}
	s.call("pause", 14, "")
	s.deny("send", 15, "--request batch-1 --limit 2")
	s.call("resume", 16, "")
	s.deny("send", 16, "--request batch-1 --limit 1")
	s.call("send", 17, "--request batch-1 --limit 2 --stop after")
	v = s.status()
	if v.Transfers != 1 || v.Recorded != 0 || v.Items[0].Status != "reserved" {
		t.Fatal("response gap hidden")
	}
	s.call("reconcile", 18, "")
	v = s.status()
	if v.Transfers != 1 || v.Recorded != 1 || v.Items[1].Status != "reserved" {
		t.Fatal("reconciliation dispatched new work")
	}
	s.call("send", 19, "--request batch-1 --limit 2")
	s.call("send", 20, "--request batch-1 --limit 2")
	v = s.status()
	if v.Transfers != 2 || v.Recorded != 2 || v.Items[0].Review.State != "verified" || v.Items[1].Review.State != "affected" {
		t.Fatal("handoff decided a case")
	}
	first, other := v.Outbox[0], v.Outbox[1]
	s.deny("callback", 20, "--delivery "+first.ID+" --recipient other --reply accept")
	s.call("callback", 21, callback(first, "reject"))
	history := len(s.status().History)
	s.call("callback", 22, callback(first, "reject"))
	if len(s.status().History) != history {
		t.Fatal("duplicate reply changed history")
	}
	s.deny("callback", 22, callback(first, "accept"))
	s.call("callback", 22, callback(other, "accept"))
	s.call("send", 23, "--request backup")
	v = s.status()
	if v.Transfers != 3 || v.Outbox[2].Recipient != "backup-mcp-live" || v.Items[1].Status != "owner_accepted" {
		t.Fatal("fallback affected another deployment")
	}
	s.call("callback", 24, callback(v.Outbox[2], "absent"))
	if s.status().Items[0].Status != "hold_ownership" {
		t.Fatal("fallback loop")
	}
	s.call("prepare", 25, "--scenario rollback --limit 2")
	v = s.status()
	if len(v.Items) != 4 || v.Items[0].Status != "superseded" || v.Items[1].Status != "owner_accepted" ||
		v.Items[3].Status != "hold_plan" || v.Items[3].Review.CurrentRound != 2 || !reflect.DeepEqual(v.Items[0].Review, live) {
		t.Fatal("obsolete plan or lost earlier evidence")
	}
	s.deny("prepare", 26, "--scenario default")
	s.deny("approve", 26, "--approval testdata/live.json")
	s.call("prepare", 27, "--scenario paired --limit 2")
	s.call("approve", 28, "--approval testdata/followup.json")
	s.call("send", 30, "--request round-2 --limit 2")
	v = s.status()
	if v.Transfers != 5 || len(v.Items) != 6 || v.Items[3].Status != "superseded" || v.Items[4].Review.CaseID != live.CaseID ||
		v.Items[4].Assignment.Round != 2 || v.Items[4].Review.State != "reopened" || v.Items[4].Review.CaseDigest == live.CaseDigest {
		t.Fatal("recurrence did not require a new plan and new proof")
	}
	s.call("timeout", 59, "")
	if s.status().Items[4].Status != "delivered" {
		t.Fatal("early timeout")
	}
	s.call("timeout", 60, "")
	s.call("send", 61, "--request duty --limit 2")
	v = s.status()
	if v.Transfers != 7 || v.Recorded != 7 || v.Outbox[6].Recipient != "eu-duty-queue" || v.Source.Business == nil ||
		v.Source.Business.Calls != 2 || v.Source.Business.Effects != 2 || v.Source.Business.Delivered != 1 || v.Source.Summary.Reopened != 2 {
		t.Fatal("local receipt confused with a business outcome")
	}
	s.call("revoke", 62, "--approval-id followup-2")
	s.deny("callback", 63, callback(v.Outbox[6], "accept"))
	s.call("rollback", 64, "")
	s.deny("resume", 65, "")
	s.deny("send", 65, "--request retired")
	v = s.status()
	if !v.Retired || !v.Paused || v.Recorded != 7 || v.Transfers != 7 || len(v.Outbox) != 7 || !reflect.DeepEqual(v.Items[0].Review, live) {
		t.Fatal("retirement lost evidence")
	}
	t.Logf("transfers=%d receipts=%d retained rows=%d audit entries=%d business deliveries=%d", v.Transfers, v.Recorded, len(v.Items), len(v.History), v.Source.Business.Delivered)
}

func TestTicketQueueMissingOwnerAndApprovalWithdrawal(t *testing.T) {
	s := newSession(t, true)
	s.call("prepare", 0, "--limit 2")
	v := s.status()
	if v.Items[1].Status != "hold_ownership" || v.Items[1].Recipient != "" || v.Items[2].Status != "hold_evidence" {
		t.Fatal("assigned an unknown owner or missing evidence")
	}
	s.deny("approve", 10, "--approval testdata/secondary.json")
	s.call("approve", 10, "--approval testdata/live.json")
	s.call("send", 10, "--request initial --stop before")
	s.call("revoke", 11, "--approval-id live-review-1")
	s.call("send", 12, "--request initial")
	s.deny("approve", 13, "--approval testdata/live.json")
	if v := s.status(); v.Transfers != 0 || v.Items[0].Status != "revoked" {
		t.Fatal("transferred after withdrawal")
	}
}

func TestTicketQueueDeliveryExpiryAndLateCallback(t *testing.T) {
	s := newSession(t, false)
	s.call("prepare", 0, "--limit 2")
	s.call("approve", 10, "--approval testdata/live.json")
	s.call("approve", 10, "--approval testdata/secondary.json")
	s.call("send", 10, "--request first")
	h := s.status().Outbox[0]
	s.deny("callback", 40, callback(h, "accept"))
	s.call("send", 45, "--request second --stop before")
	s.call("send", 270, "--request second")
	v := s.status()
	if v.Transfers != 1 || v.Items[1].Status != "expired" {
		t.Fatal("transferred at expiry")
	}
	s.deny("approve", 270, "--approval testdata/secondary.json")
	s.deny("send", 30, "--request clock-rewind")
}

func TestTicketQueueUsage(t *testing.T) {
	var b bytes.Buffer
	if err := run([]string{"--help"}, &b, &b); err != nil || !strings.Contains(b.String(), "演练") || !strings.Contains(b.String(), "approval") {
		t.Fatal("missing help")
	}
	for _, args := range []string{"", "--action init", "--state x --action status --approval foo", "--action send --state x", "--action init --state x --at bad", "--action prepare --state x --at 2026-12-20T12:55:20+01:00"} {
		if _, err := parse(strings.Fields(args), &b); err == nil {
			t.Fatalf("accepted %q", args)
		}
	}
	s := newSession(t, false)
	s.deny("prepare", 0, "--limit 3")
	s.deny("prepare", 0, "--scenario moved")
	s.deny("prepare", 0, "--scenario unsupported")
	s.deny("approve", 20, "--approval testdata")
	s.deny("approve", 20, "--approval main.go")
	s.deny("send", 20, "--request send --stop unknown")
}
