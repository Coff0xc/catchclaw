package workbench

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func briefWorkspace(t *testing.T) snapshot {
	t.Helper()
	data, err := Load("sample")
	if err != nil {
		t.Fatal(err)
	}
	return indexWorkspace(data, nil)
}

func briefCase(t *testing.T, w snapshot, subject string) *Case {
	t.Helper()
	for _, c := range w.byID {
		if c.Subject == subject {
			return c
		}
	}
	t.Fatalf("case %s missing", subject)
	return nil
}

func TestBriefSingleScopedCaseAndCurrentAssignment(t *testing.T) {
	w := briefWorkspace(t)
	c := briefCase(t, w, "support-mcp")
	due := time.Date(2026, 12, 27, 10, 0, 0, 0, time.FixedZone("test", 3600))
	w.setAssignment(c.ID, assignment{Version: 1, Round: c.Lifecycle.Round, Assignee: "shift-night", Status: "assigned", Due: due, Reference: "token-private", Actor: "internal-actor"})
	b, ok := w.brief(c.ID)
	if !ok || b.Owner != "team-support-mcp" || b.Assignee != "shift-night" || b.CaseID != c.ID {
		t.Fatal(b)
	}
	for _, text := range []string{b.ZH, b.EN} {
		for _, part := range []string{c.ID, "example-enterprise", "eu-demo", "prod-sim", "public-ingress", "support-mcp", "team-support-mcp",
			"shift-night", "2026-12-27T09:00:00Z", "2026-12-20T12:30:00Z", "2026-12-20T12:31:00Z", "gateway-v2", "gateway-v3",
			c.Events[0].Evidence[0].Observation, c.Events[0].Review.Checks[1].Evidence.Observation} {
			if !strings.Contains(text, part) {
				t.Fatalf("missing %s in %s", part, text)
			}
		}
		for _, private := range []string{"token-private", "internal-actor", "agent-admin", "refund-shared", "mcp-live", "T-17", "support-mcp.entry.example", "ingress-recurrence.json", "catchclaw.ingress-verification", "change-support-mcp-v2"} {
			if strings.Contains(text, private) {
				t.Fatal("handoff leaked unrelated or raw information")
			}
		}
	}
	if !strings.Contains(b.ZH, "正例") || !strings.Contains(b.ZH, "反例") || !strings.Contains(b.EN, "unauthorized") || !strings.Contains(b.EN, "active revision") {
		t.Fatal("readback and regression instructions missing")
	}
	raw, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	var wire map[string]string
	if json.Unmarshal(raw, &wire) != nil || len(wire) != 5 || wire["case_id"] != c.ID || wire["zh"] != b.ZH || wire["en"] != b.EN ||
		wire["assignee"] != b.Assignee || wire["owner"] != b.Owner {
		t.Fatal("brief wire format")
	}
	if _, ok := w.brief("other"); ok {
		t.Fatal("unrelated case")
	}
	if _, ok := (snapshot{}).brief(c.ID); ok {
		t.Fatal("empty workspace exposed a case")
	}
}

func TestBriefReopenDoesNotAdoptOldAssignee(t *testing.T) {
	w := briefWorkspace(t)
	c := briefCase(t, w, "mcp-live")
	w.setAssignment(c.ID, assignment{Version: 2, Round: 1, Assignee: "previous-team", Status: "acknowledged", Due: time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)})
	b, ok := w.brief(c.ID)
	if !ok || b.Assignee != "" || !strings.Contains(b.EN, "unassigned") || !strings.Contains(b.ZH, "待分派") {
		t.Fatal(b)
	}
	for _, text := range []string{b.ZH, b.EN} {
		for _, v := range []string{"catalog-mcp", "DEMO-MCP-01", "owner-mcp-live", "1.3.0", "1.3.1", "dependency-smoke", "runtime-rollback", "2026-12-20T12:21:00Z"} {
			if !strings.Contains(text, v) {
				t.Fatalf("missing %s", v)
			}
		}
		for _, forbidden := range []string{"mcp-secondary", "mcp-unknown", "previous-team", "2026-12-30", "owner-plugin", "supply-recurrence.json"} {
			if strings.Contains(text, forbidden) {
				t.Fatal("unrelated deployment or expired assignment leaked")
			}
		}
	}
	unknown := briefCase(t, w, "mcp-unknown")
	u, _ := w.brief(unknown.ID)
	if !strings.Contains(u.EN, "resolved version") || !strings.Contains(u.ZH, "runtime-v1") || strings.Contains(u.EN, "dependency-smoke") ||
		strings.Contains(u.ZH, "1.3.1") || strings.Contains(u.EN, "owner-mcp-live") {
		t.Fatal("unknown runtime inherited another deployment's evidence")
	}
}

func TestBriefRefundStatesAndOpaqueEvidence(t *testing.T) {
	w := briefWorkspace(t)
	c := briefCase(t, w, "T-17")
	b, ok := w.brief(c.ID)
	if !ok || b.Owner != "team:payments" {
		t.Fatal(b)
	}
	for _, text := range []string{b.ZH, b.EN} {
		for _, v := range []string{"T-17", "demo-eu", "refund-shared", "2026-12-20T10:00:00Z", "2026-12-20T10:10:00Z", "12000", "2000", "CNY", "sha256:"} {
			if !strings.Contains(text, v) {
				t.Fatalf("missing %s", v)
			}
		}
		for _, v := range []string{"order-a", "agent:support", "reviewer:payments", "support-01", "owner-mcp", "public-ingress", "refund_amount", `"timeline"`} {
			if strings.Contains(text, v) {
				t.Fatalf("unneeded detail %s", v)
			}
		}
	}
	if !strings.Contains(b.EN, "Tool attempts 2") || !strings.Contains(b.EN, "Ledger transactions 2") || !strings.Contains(b.ZH, "撤权") ||
		!strings.Contains(b.EN, "Approved limit 10000") || !strings.Contains(b.ZH, "审批额度 10000") ||
		!strings.Contains(b.EN, "Authorization sha256:") || !strings.Contains(b.EN, "Attempt sha256:") || !strings.Contains(b.ZH, "交易 sha256:") {
		t.Fatal("refund tool attempts and independent effects were conflated")
	}
}

func TestBriefRedactionConflictAndMissingEvidence(t *testing.T) {
	w := briefWorkspace(t)
	c := briefCase(t, w, "support-mcp")
	c.Owner = "ghp_test_credential"
	c.Scope.TenantID = "sk-cannot-include"
	c.Events[0].Evidence = []Reference{{Observation: "pretend-token", Revision: "private-key"}}
	c.Events[0].Reasons = []string{"untrusted-token"}
	c.Events[0].Facts = []Fact{{"authentication", "bearer-secret"}, {"effective_revision", "sk-not-public"}, {"other", "do not copy"}}
	c.Events[0].Review = nil
	w.setAssignment(c.ID, assignment{Round: c.Lifecycle.Round, Assignee: "ghp_untrusted", Status: "assigned"})
	b, ok := w.brief(c.ID)
	if !ok || b.Owner != "" || b.Assignee != "" || !strings.Contains(b.EN, "references needed") {
		t.Fatal(b)
	}
	text := b.EN + b.ZH
	for _, v := range []string{"ghp_", "sk-", "pretend-token", "bearer", "untrusted-token", "do not copy"} {
		if strings.Contains(text, v) {
			t.Fatalf("sensitive value %s", v)
		}
	}
	c.Lifecycle.Conflict = true
	c.Decision = "conflicting_reports"
	c.Events[0].Evidence = []Reference{{Observation: evidence.HashBytes([]byte("conflict"))}}
	b, ok = w.brief(c.ID)
	if !ok || !strings.Contains(b.EN, "Conflicting") || strings.Contains(b.EN, "sha256:") {
		t.Fatal("chose one of two conflicting readbacks")
	}
}

func TestBriefAllSampleKindsKeepEvidenceScoped(t *testing.T) {
	w := briefWorkspace(t)
	for _, c := range w.Cases {
		b, ok := w.brief(c.ID)
		if !ok || b.CaseID != c.ID || b.ZH == "" || b.EN == "" {
			t.Fatal(c.ID)
		}
		for _, other := range w.Cases {
			if c.ID != other.ID && slices.Contains(strings.Fields(b.EN), other.ID) {
				t.Fatal("mixed case IDs")
			}
		}
	}
}
