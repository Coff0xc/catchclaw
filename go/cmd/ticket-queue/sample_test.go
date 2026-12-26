package main

import (
	"os"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ticket"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func TestRegisteredApprovals(t *testing.T) {
	for _, name := range []string{"live", "secondary", "followup"} {
		raw, err := os.ReadFile("testdata/" + name + ".json")
		if err != nil {
			t.Fatal(err)
		}
		a, err := ticket.ParseQueueApproval(raw)
		if err != nil {
			t.Fatal(err)
		}
		ref, err := evidence.HashValue(a)
		if err != nil {
			t.Fatal(err)
		}
		if directory(false).Approvals[a.ID] != ref {
			t.Fatalf("unregistered %s", a.ID)
		}
	}
}

func TestLocalReviewAndRouting(t *testing.T) {
	for _, name := range []string{"default", "duplicate", "rollback", "paired", "revoked", "expired", "stale-plan", "missing"} {
		exchange, r, err := localReview(name)
		if err != nil {
			t.Fatal(err)
		}
		p, err := ticket.PrepareInput(exchange, r, directory(false))
		if name == "revoked" || name == "expired" || name == "stale-plan" {
			if err == nil {
				t.Fatalf("accepted %s", name)
			}
			continue
		}
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		rows, summary := p.Preview()
		if summary.External.State == "" || len(rows) == 0 {
			t.Fatal("empty read model")
		}
		switch name {
		case "default":
			if rows[0].Review.State != "verified" || rows[1].Review.State != "affected" || rows[2].Status != "hold_evidence" {
				t.Fatal("conflated ticket with deployment")
			}
		case "duplicate":
			if summary.External.Duplicates != 2 {
				t.Fatal("missing duplicate callbacks")
			}
		case "rollback":
			if rows[0].Status != "hold_plan" || rows[0].Review.State != "reopened" {
				t.Fatal("old plan assigned to recurrence")
			}
		case "paired":
			if summary.Business == nil || summary.Business.Calls != 2 || summary.Business.Delivered != 1 {
				t.Fatal("missing business outcomes")
			}
		case "missing":
			if rows[0].Status != "hold_evidence" {
				t.Fatal("missing history was delivered")
			}
		}
	}
}
