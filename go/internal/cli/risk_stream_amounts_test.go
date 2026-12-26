package cli

import (
	"bytes"
	"encoding/json"
	"maps"
	"path/filepath"
	"slices"
	"testing"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/stream"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
)

// Work on independent in-memory copies of the seven public demo exports.
// The amounts below are integer minor units, including the known zero.
func refundAmountSources(t *testing.T, variant string) []stream.Export {
	t.Helper()
	scale := 1
	if variant == "unknown-dollars" {
		scale = 100
	}
	var exports []stream.Export
	for _, source := range []string{"directory", "approved-tasks", "effective-permissions", "task-instances", "business-approvals", "tool-runtime", "business-ledger"} {
		raw := refundFixture(t, source)
		var doc historyExport
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		switch source {
		case "business-approvals":
			first := doc.Records[0].(map[string]any)
			first["currency"], first["limit_minor"] = "USD", 500*scale
			second := maps.Clone(first)
			second["event_id"], second["authorization_id"] = "approval-B", "approval-B"
			switch variant {
			case "known":
			case "mixed":
				second["currency"] = "EUR"
			default:
				delete(second, "currency")
				delete(second, "limit_minor")
			}
			doc.Records = append(doc.Records, second)
		case "tool-runtime":
			for _, record := range doc.Records {
				row := record.(map[string]any)
				if row["operation_id"] == "op-2" {
					row["authorization_id"] = "approval-B"
				}
			}
		case "business-ledger":
			first, second := doc.Records[0].(map[string]any), doc.Records[1].(map[string]any)
			first["currency"], first["amount_minor"] = "USD", 100*scale
			second["currency"], second["amount_minor"] = "USD", 200*scale
			switch variant {
			case "mixed":
				second["currency"] = "EUR"
			case "zero", "nonmonetary":
				if variant == "zero" {
					first["amount_minor"] = 0
				}
				second["status"] = "failed"
				delete(second, "currency")
				delete(second, "amount_minor")
			}
		default:
			exports = append(exports, stream.Export{Source: source, Data: raw})
			continue
		}
		doc.BatchID = "amount-" + variant + "-" + source
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		exports = append(exports, stream.Export{Source: source, Data: data})
	}
	return exports
}

func amountValue(v *int64) any {
	if v == nil {
		return nil
	}
	return *v
}

func checkRefundAmountReport(t *testing.T, variant string, r verification.BehaviorReport) {
	t.Helper()
	if len(r.Coverage) != 4 || r.OperationCount != 2 || r.AttemptCount != 2 || len(r.Authorizations) != 2 || len(r.ConfirmedEffects) != 2 {
		t.Fatalf("lost an operation, authorization or ledger observation")
	}
	for _, c := range r.Coverage {
		if c.State != "reported" || c.LastComplete == nil || c.LastComplete.Before(r.At) {
			t.Fatal("incomplete synthetic source", c.Format)
		}
	}
	uncertain := variant == "unknown" || variant == "unknown-dollars"
	limit, first, second := int64(500), int64(100), int64(200)
	if variant == "unknown-dollars" {
		limit, first, second = 50_000, 10_000, 20_000
	}
	if uncertain {
		for i, amount := range []int64{first, second} {
			effect := r.ConfirmedEffects[i]
			if effect.Status != "settled" || effect.Currency != "USD" || amountValue(effect.AmountMinor) != amount {
				t.Fatal("an independently observed settlement changed")
			}
		}
	}
	if variant == "zero" {
		first = 0
	}
	for _, a := range r.Authorizations {
		switch a.AuthorizationID {
		case "approval-T-17":
			if a.Currency != "USD" || amountValue(a.LimitMinor) != limit || amountValue(a.GrossMinor) != first || amountValue(a.NetMinor) != first {
				t.Fatal("lost independently known first subtotal")
			}
		case "approval-B":
			if uncertain && (a.Currency != "" || a.GrossMinor != nil || a.NetMinor != nil || a.ExcessMinor != nil) {
				t.Fatal("invented a second subtotal")
			}
		default:
			t.Fatal("unexpected authorization")
		}
	}
	if uncertain && (r.Decision != "violated" || !slices.Contains(r.ReasonCodes, "currency_outside_authorization")) {
		t.Fatal("lost confirmed currency violation")
	}
	checkRefundAmountTotals(t, variant, r.TransactionCount, r.Currency, r.GrossMinor, r.NetMinor, r.ExcessMinor)
}

func checkRefundAmountTotals(t *testing.T, variant string, count int, currency string, gross, net, excess *int64) {
	t.Helper()
	switch variant {
	case "unknown", "unknown-dollars", "mixed":
		if count != 2 || currency != "" || gross != nil || net != nil || excess != nil {
			t.Fatalf("incomplete monetary coverage: transactions=%d currency=%q gross=%v net=%v historical_excess=%v", count, currency, amountValue(gross), amountValue(net), amountValue(excess))
		}
	default:
		n, total := 1, int64(100)
		if variant == "zero" {
			total = 0
		}
		if variant == "known" {
			n, total = 2, 300
		}
		if count != n || currency != "USD" || amountValue(gross) != total || amountValue(net) != total || amountValue(excess) != int64(0) {
			t.Fatalf("known amount changed: transactions=%d currency=%q gross=%v net=%v historical_excess=%v", count, currency, amountValue(gross), amountValue(net), amountValue(excess))
		}
	}
}

func TestRefundAmountCoverage(t *testing.T) {
	for _, variant := range []string{"unknown", "unknown-dollars", "known", "zero", "nonmonetary", "mixed"} {
		t.Run(variant, func(t *testing.T) {
			_, policy := readRefundPolicy(t)
			ctx, at := t.Context(), historyTime("10:10:00")
			exports := refundAmountSources(t, variant)
			var batches []ingest.Batch
			for _, item := range exports {
				route, err := policy.Authorize(item.Source, policy.Region)
				if err != nil {
					t.Fatal(err)
				}
				batch, err := ingest.Normalize(route, item.Data, at)
				if err != nil {
					t.Fatal(err)
				}
				batches = append(batches, batch)
			}
			query := inventory.Query{TenantID: policy.TenantID, Region: policy.Region, Scope: refundScope, At: at}
			raw, err := verification.AnalyzeBehavior(ctx, query, at, "T-17", policy, batches)
			if err != nil {
				t.Fatal(err)
			}
			checkRefundAmountReport(t, variant, raw)
			path := filepath.Join(t.TempDir(), "amount.db")
			s, err := stream.Open(path, policy, refundScope, false)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			// Index the task before its ledger arrives to force a real tail.
			if _, err := s.AppendBatch(exports[:len(exports)-1], at); err != nil {
				t.Fatal(err)
			}
			if _, err := s.BuildTaskIndex(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := s.AppendBatch(exports[len(exports)-1:], at); err != nil {
				t.Fatal(err)
			}
			for _, eventOnly := range []bool{false, true} {
				snap, err := s.QueryWithOptions(ctx, "T-17", at, at, stream.QueryOptions{EventOnly: eventOnly, CompareFull: true})
				if err != nil || !snap.ComparedFullReplay {
					t.Fatalf("replay failed: %v", err)
				}
				checkRefundAmountReport(t, variant, snap.Report)
				if !bytes.Equal(encodeRefundReport(t, snap.Report), encodeRefundReport(t, raw)) {
					t.Fatal("full report differs from raw input")
				}
			}
			var timing stream.QueryTiming
			page, err := s.PageWithReuse(ctx, "T-17", at, at, stream.QueryOptions{Timing: &timing})
			if err != nil || timing.Path != "tail" {
				t.Fatal("incremental query", timing.Path, err)
			}
			checkRefundAmountTotals(t, variant, page.TransactionCount, page.Currency, page.GrossMinor, page.NetMinor, page.ExcessMinor)
			if _, err := s.BuildCheckpoint(ctx, at, at); err != nil {
				t.Fatal(err)
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := stream.Open(path, policy, refundScope, true)
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			cold := compareCheckpoint(t, reopened, "T-17", at, at, true)
			checkRefundAmountTotals(t, variant, cold.TransactionCount, cold.Currency, cold.GrossMinor, cold.NetMinor, cold.ExcessMinor)
		})
	}
}
