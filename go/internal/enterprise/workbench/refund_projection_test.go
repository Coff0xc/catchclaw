package workbench

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/refundreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Replay two distinct operations through the real local review boundary.
// Change only copies of the public seven-source fixture.
func missingGrantCurrency(t *testing.T) []byte {
	t.Helper()
	var in refundreview.Input
	if err := json.Unmarshal(refundreview.Sample(), &in); err != nil {
		t.Fatal(err)
	}
	for i, raw := range in.Exports {
		var doc map[string]any
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		rows := doc["records"].([]any)
		switch doc["source_id"] {
		case "business-approvals":
			a := rows[0].(map[string]any)
			a["currency"], a["limit_minor"] = "USD", 500
			b := maps.Clone(a)
			b["authorization_id"], b["event_id"] = "approval-B", "approval-B"
			delete(b, "currency")
			delete(b, "limit_minor")
			doc["records"] = append(rows, b)
		case "tool-runtime":
			for _, item := range rows {
				r := item.(map[string]any)
				if r["operation_id"] == "op-2" {
					r["authorization_id"] = "approval-B"
				}
			}
		case "business-ledger":
			for j, item := range rows {
				r := item.(map[string]any)
				r["currency"], r["amount_minor"] = "USD", (j+1)*100
			}
		default:
			continue
		}
		v, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		in.Exports[i] = v
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestRefundProjectionFromEarlierReport(t *testing.T) {
	input := missingGrantCurrency(t)
	r, err := refundreview.Evaluate(input)
	if err != nil || r.TransactionCount != 2 || r.GrossMinor != nil || r.NetMinor != nil || r.ExcessMinor != nil ||
		!slices.Contains(r.ReasonCodes, "currency_outside_authorization") {
		t.Fatalf("incomplete settlement shown as a total: %v %v", r.ReasonCodes, err)
	}
	// Recreate just the four earlier summary fields. Neither original
	// evidence nor the signed result digest is rewritten on import.
	hundred, zero := int64(100), int64(0)
	r.Currency, r.GrossMinor, r.NetMinor, r.ExcessMinor = "USD", &hundred, &hundred, &zero
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	before := summarizeRefund(refundRecord{}, activity{}, r)
	if before.Gross != "" || before.Net != "" || before.Excess != "" || before.Transactions != 2 {
		t.Fatal("restored summary adopted an unsupported total")
	}
	dir := t.TempDir()
	s, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	h := s.handler(localHost)
	if res := request(h, "POST", "/api/reports", Artifact{Filename: "amount.json", Raw: raw}); res.Code != 200 {
		t.Fatal(res.Code, res.Body)
	}
	base := "/api/cases/" + subjectID(t, s, "T-17")
	check := func(h http.Handler, comparisons int) {
		t.Helper()
		got := request(h, "GET", base)
		var view caseView
		if got.Code != 200 || json.Unmarshal(got.Body.Bytes(), &view) != nil || len(view.Events) != 1 || len(view.Comparisons) != comparisons {
			t.Fatal("case view", got.Code)
		}
		if view.RefundFacts == nil || view.RefundFacts.Gross != "" || view.RefundFacts.Net != "" || view.RefundFacts.Excess != "" {
			t.Fatal("unsupported handoff values")
		}
		event := view.Events[0]
		if !slices.Contains(event.Facts, Fact{"transactions", "2"}) || slices.ContainsFunc(event.Facts, func(f Fact) bool { return f.Label == "gross_minor" || f.Label == "excess_minor" }) {
			t.Fatal(event.Facts)
		}
		original := request(h, "GET", "/api/reports/"+event.Artifact)
		if original.Code != 200 || !bytes.Equal(original.Body.Bytes(), raw) {
			t.Fatal("original evidence changed")
		}
		file := request(h, "GET", base+"/refund/handoff/"+view.RefundFacts.Revision)
		var handoff refundHandoff
		if file.Code != 200 || json.Unmarshal(file.Body.Bytes(), &handoff) != nil || handoff != *view.RefundFacts {
			t.Fatal("handoff projection mismatch")
		}
	}
	check(h, 0)
	res := protectedRequest(h, "", "POST", base+"/refund/upload", string(input))
	var comparison refundSummary
	if res.Code != 200 || json.Unmarshal(res.Body.Bytes(), &comparison) != nil || comparison.Transactions != 2 ||
		comparison.Gross != "" || comparison.Net != "" || comparison.Excess != "" || comparison.Decision != "violated" {
		t.Fatalf("wrong independent result %d %+v", res.Code, comparison)
	}
	check(h, 1)
	if err := s.close(); err != nil {
		t.Fatal(err)
	}
	next, err := newSession(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	defer next.close()
	check(next.handler(localHost), 1)
}

func TestRefundProjectionKeepsFindingCitations(t *testing.T) {
	r, err := refundreview.Evaluate(refundreview.Sample())
	if err != nil {
		t.Fatal(err)
	}
	unique := verification.BehaviorCitation{ObservationRef: evidence.HashBytes([]byte("orphan")), SourceRunRef: evidence.HashBytes([]byte("source")), Revision: "1"}
	first := r.Timeline[0].Citations[0]
	r.Timeline = []verification.BehaviorTimelineItem{{Citations: []verification.BehaviorCitation{first}}}
	r.Findings = []verification.BehaviorFinding{{Reason: "attempt_operation_missing", Citations: []verification.BehaviorCitation{first, unique, unique}}}
	rows, err := behaviorRows(Artifact{}, r)
	if err != nil || len(rows) != 1 {
		t.Fatal(err)
	}
	got := rows[0].event.Evidence
	if len(got) != 2 || got[0].Observation != first.ObservationRef || got[1].Observation != unique.ObservationRef {
		t.Fatal("case evidence omitted or duplicated", got)
	}
	// A separate non-monetary operation cannot erase a known amount.
	r.ReasonCodes = nil
	r.Authorizations = append(r.Authorizations, verification.BehaviorAuthorizationResult{})
	if visibleRefundTotals(r).GrossMinor == nil {
		t.Fatal("non-monetary grant masked a known amount")
	}
}
