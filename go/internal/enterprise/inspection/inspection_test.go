package inspection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/supply"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func bundledSupply(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../workbench/material/supply.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func native(t *testing.T, raw []byte) material {
	t.Helper()
	var m material
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}
func encoded(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func replaced(t *testing.T, raw []byte, from, to string) []byte {
	t.Helper()
	if !bytes.Contains(raw, []byte(from)) {
		t.Fatal("fixture has changed", from)
	}
	return bytes.Replace(raw, []byte(from), []byte(to), 1)
}

func evaluate(t *testing.T, p *Plan, at, known time.Time) Report {
	t.Helper()
	r, err := p.Evaluate(t.Context(), at, known)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Checks) != 3 || r.Revision != p.Preview().Revision || !r.KnownAt.Equal(known) ||
		r.TenantID != Tenant || r.Region != Region || r.Environment != Environment {
		t.Fatal("incomplete envelope")
	}
	for i, c := range r.Checks {
		if n := len(c.Items); n != []int{2, 3, 1}[i] || c.Confirmed+c.Expected+c.Pending != n {
			t.Fatalf("lost denominator for %s", c.Kind)
		}
		for _, item := range c.Items {
			if item.ReportDigest == "" || item.Subject == "" || item.Reason == "" || (item.Status == "expected") != (item.Assignee == "") {
				t.Fatal("missing verification or routing", item)
			}
		}
	}
	return r
}

func checkDigest(t *testing.T, v any, got string) {
	t.Helper()
	want, err := evidence.HashValue(v)
	if err != nil || want != got {
		t.Fatal("different native report", want, got, err)
	}
}

func TestScopedInspection(t *testing.T) {
	p, err := New(bundledSupply(t))
	if err != nil {
		t.Fatal(err)
	}
	preview := p.Preview()
	snap := preview.PaymentAt
	q := inventory.Query{TenantID: Tenant, Region: Region, Scope: ingest.Scope{Environment: Environment, Connector: paymentConnector}, At: snap}
	_, permission, err := verification.AssessSnapshot(t.Context(), q, p.payment.policy.Sources, p.payment.batches)
	if err != nil {
		t.Fatal(err)
	}
	for n, mins := range []time.Duration{1, 21, 31} {
		at := snap.Add(mins * time.Minute)
		r := evaluate(t, p, at, at)
		a, m, b := r.Checks[0], r.Checks[1], r.Checks[2]
		if a.Kind != "permission" || m.Kind != "component" || b.Kind != "refund" || a.At != snap || b.At != snap || m.At != at ||
			a.Confirmed != 1 || a.Expected != 1 || a.Items[0].Decision != "preserved" || a.Items[1].Decision != "excessive" ||
			a.Items[1].Assignee != "team-returns" || a.Items[1].Reason != "effective_condition_broader" {
			t.Fatal("access", a)
		}
		for i, item := range a.Items {
			checkDigest(t, permission, item.ReportDigest)
			if item.Subject != accessTargets[i] || len(item.Evidence) != 3 {
				t.Fatal("permission proof", item)
			}
		}
		if m.Items[0].Decision != []string{"affected", "fixed", "affected"}[n] ||
			m.Items[0].Version != []string{"1.3.0", "1.3.1", "1.3.0"}[n] || m.Items[1].Decision != "affected" ||
			m.Items[2].Status != "pending" || m.Items[2].Assignee != "platform-team" || m.Pending != 1 {
			t.Fatal("component", m)
		}
		for i, item := range m.Items {
			cq := q
			cq.At, cq.Scope.Connector = at, componentConnector
			direct, err := supply.Discover(supply.Query{Query: sourceview.Query{Query: cq, KnownAt: at, MaxAge: maxAge},
				SupplySlot: ingest.SupplySlot{DeploymentID: componentTargets[i], DependencyID: "primary"}, AdvisoryID: advisory}, p.component.policy, p.component.batches)
			if err != nil {
				t.Fatal(err)
			}
			checkDigest(t, direct, item.ReportDigest)
			if item.Subject != componentTargets[i] || len(item.Evidence) != 3 || item.Owner != "owner-"+item.Subject {
				t.Fatal("component proof", item)
			}
			for j, ref := range direct.Findings[0].Evidence {
				if item.Evidence[j] != ref.Observation {
					t.Fatal("evidence order")
				}
			}
		}
		direct, err := verification.AnalyzeBehavior(t.Context(), q, at, task, p.payment.policy, p.payment.batches)
		if err != nil {
			t.Fatal(err)
		}
		pay := b.Items[0]
		checkDigest(t, direct, pay.ReportDigest)
		var refs []string
		for ref := range direct.EvidenceCitations {
			refs = append(refs, ref.ObservationRef)
		}
		if pay.Subject != task || pay.Assignee != "team-payments" || pay.Status != "confirmed" || pay.Reason != "amount_limit_exceeded" ||
			!slices.Equal(refs, pay.Evidence) || len(refs) != 8 || pay.Payment == nil || *pay.Payment != (Payment{2, "EUR", 17500, 1500}) {
			t.Fatalf("payment=%+v proof=%d reasons=%v unresolved=%d coverage=%v", pay.Payment, len(refs), direct.ReasonCodes, len(direct.UnresolvedEffects), direct.Coverage)
		}
		t.Logf("effective=%s permissions=%d/%d/%d versions=%d/%d/%d refund=%s %d posted=%d above_limit=%d",
			at.Format(time.RFC3339), a.Confirmed, a.Expected, a.Pending, m.Confirmed, m.Expected, m.Pending, pay.Payment.Currency, pay.Payment.Transactions, pay.Payment.GrossMinor, pay.Payment.ExcessMinor)
	}
}

func TestInspectionBoundaries(t *testing.T) {
	s := bundledSupply(t)
	p, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	at := p.Preview().PaymentAt
	for _, pair := range [][2]time.Time{{{}, at}, {at.Add(-time.Nanosecond), at}, {at, at.Add(-time.Nanosecond)}} {
		if r, err := p.Evaluate(t.Context(), pair[0], pair[1]); err == nil || len(r.Checks) != 0 {
			t.Fatal("invalid cutoff")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := p.Evaluate(ctx, at, at); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	last := at.Add(maxAge)
	if r := evaluate(t, p, last, last); r.Checks[2].Confirmed != 1 {
		t.Fatal("boundary lost real payment")
	}
	expired := last.Add(time.Nanosecond)
	for _, c := range evaluate(t, p, expired, expired).Checks {
		if c.Pending != len(c.Items) {
			t.Fatal("stale confirmation", c)
		}
		for _, item := range c.Items {
			if item.Payment != nil {
				t.Fatal("stale amount")
			}
		}
	}
	duplicate := native(t, payments)
	duplicate.Exports = append(duplicate.Exports, duplicate.Exports[0])
	for _, raw := range [][]byte{
		replaced(t, payments, "example-enterprise", "demo-eu"),
		replaced(t, payments, "prod-sim", "other"),
		replaced(t, payments, "synthetic", "field"),
		replaced(t, payments, "payments-ledger", "refund-service"),
		replaced(t, payments, "team-payments", "other-team"),
		encoded(t, duplicate), make([]byte, maxBundle+1),
	} {
		if plan, err := build(raw, s); err == nil || plan != nil {
			t.Fatal("foreign, duplicated or unauthorized material accepted")
		}
	}
	other := native(t, payments)
	other.Exports[6] = replaced(t, other.Exports[6], Tenant, "demo-eu")
	if _, err := build(encoded(t, other), s); err == nil {
		t.Fatal("same task across tenants")
	}
	if _, err := New(replaced(t, s, "vendor-assurance", "test")); err == nil {
		t.Fatal("untrusted component authority")
	}
}

func TestInspectionReplay(t *testing.T) {
	raw := bundledSupply(t)
	p, err := New(raw)
	if err != nil {
		t.Fatal(err)
	}
	at := p.Preview().PaymentAt.Add(time.Minute)
	a := evaluate(t, p, at, at)
	again, err := New(append([]byte("\r\n"), raw...))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(a, evaluate(t, again, at, at)) {
		t.Fatal("whitespace or reopening changed evidence")
	}
	view := p.Preview()
	view.PermissionTargets[0] = "other"
	view.ComponentTargets[0] = "other"
	clear(raw)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			r, err := p.Evaluate(t.Context(), at, at)
			if err != nil || !reflect.DeepEqual(r, a) {
				t.Error("concurrent result changed", err)
				return
			}
			r.Checks[0].Items[0].Evidence[0] = "other"
			r.Checks[1].Items[1].Evidence[0] = "other"
			if pay := r.Checks[2].Items[0].Payment; pay != nil {
				pay.GrossMinor = 0
			}
		})
	}
	wg.Wait()
	if !reflect.DeepEqual(a, evaluate(t, p, at, at)) || p.Preview().PermissionTargets[0] != accessTargets[0] ||
		p.Preview().ComponentTargets[0] != componentTargets[0] {
		t.Fatal("mutated plan")
	}
}
