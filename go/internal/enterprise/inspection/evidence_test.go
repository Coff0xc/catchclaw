package inspection

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"testing"
	"time"
)

func exercisePlan(t *testing.T, payment, component material) *Plan {
	t.Helper()
	p, err := build(encoded(t, payment), encoded(t, component))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestIndependentInspectionEvidence(t *testing.T) {
	s := native(t, bundledSupply(t))
	base := exercisePlan(t, native(t, payments), s)
	start := base.Preview().PaymentAt
	at := start.Add(time.Minute)
	want := evaluate(t, base, at, at)
	for _, sample := range []struct {
		name   string
		change func(*material)
	}{
		{"missing ledger", func(m *material) { m.Exports = m.Exports[:6] }},
		{"late ledger", func(m *material) { m.Exports[6] = replaced(t, m.Exports[6], "12:00:00Z", "12:10:00Z") }},
		{"unavailable approval", func(m *material) { m.Exports = slices.Delete(m.Exports, 4, 5) }},
		{"conflicting transaction", func(m *material) { m.Exports[6] = replaced(t, m.Exports[6], "credit-2", "credit-1") }},
		{"effective after calls", func(m *material) {
			m.Exports[2] = bytes.ReplaceAll(m.Exports[2], []byte("11:50:00Z"), []byte("11:59:00Z"))
		}},
		{"permission revision", func(m *material) { m.Exports[2] = replaced(t, m.Exports[2], "checkout-v4", "checkout-v5") }},
	} {
		t.Run(sample.name, func(t *testing.T) {
			m := native(t, payments)
			sample.change(&m)
			p := exercisePlan(t, m, s)
			r := evaluate(t, p, at, at)
			if r.Revision == want.Revision || !reflect.DeepEqual(want.Checks[1], r.Checks[1]) {
				t.Fatal("unrelated component report changed or no revision")
			}
			item := r.Checks[2].Items[0]
			if item.Status == "expected" || item.Assignee == "" || item.Payment != nil {
				t.Fatal("uncertain payment presented as complete", item)
			}
			switch sample.name {
			case "late ledger":
				known := start.Add(10 * time.Minute)
				after := evaluate(t, p, at, known)
				called := after.Checks[2].Items[0]
				if item.Status != "pending" || called.Payment == nil || called.Payment.ExcessMinor != 1500 || after.Checks[2].At != start || item.ReportDigest == called.ReportDigest {
					t.Fatal("late record mishandled", called)
				}
			case "effective after calls", "permission revision":
				if len(item.Gaps) == 0 || item.Reason != "amount_limit_exceeded" || item.Status != "confirmed" || r.Checks[0].Expected != 1 || r.Checks[0].Confirmed != 1 {
					t.Fatal("a later permission snapshot hid the ledger finding")
				}
			default:
				if item.Status != "pending" {
					t.Fatal("confirmed without support", item)
				}
			}
		})
	}
}

func TestInspectionOmissionsAndReplacement(t *testing.T) {
	supplyRaw := bundledSupply(t)
	m := native(t, payments)
	base := exercisePlan(t, m, native(t, supplyRaw))
	at := base.Preview().PaymentAt.Add(time.Minute)
	want := evaluate(t, base, at, at)
	for _, source := range []int{0, 1, 2} {
		altered := native(t, supplyRaw)
		altered.Exports = slices.Delete(altered.Exports, source, source+1)
		p := exercisePlan(t, m, altered)
		r := evaluate(t, p, at, at)
		if r.Checks[1].Pending != 3 || !reflect.DeepEqual(want.Checks[0], r.Checks[0]) || !reflect.DeepEqual(want.Checks[2], r.Checks[2]) {
			t.Fatal("missing component evidence changed an independent check", source, r.Checks[1])
		}
	}
	// Change inventory and runtime together. Their new common binding is
	// internally consistent, but it is not the registered plan binding.
	changed := native(t, supplyRaw)
	for _, i := range []int{0, 1} {
		changed.Exports[i] = replaced(t, changed.Exports[i], "mcp-live-v1", "mcp-live-v2")
	}
	r := evaluate(t, exercisePlan(t, m, changed), at, at)
	item := r.Checks[1].Items[0]
	if item.Status != "pending" || item.Assignee != "asset-team" || item.Binding != "" || item.Owner != "" || item.Reason != "component_binding_changed" {
		t.Fatal("new binding adopted an old owner", item)
	}
	otherAsset := native(t, payments)
	otherAsset.Exports[0] = replaced(t, otherAsset.Exports[0], "agent:payments-agent", "agent:other")
	other := evaluate(t, exercisePlan(t, otherAsset, native(t, supplyRaw)), at, at)
	if entry := other.Checks[0].Items[0]; entry.Status != "pending" || entry.Owner != "" || entry.Assignee != "operations-registry" {
		t.Fatal("unregistered asset inherited a permission cell", entry)
	}
	// The independent permission denominator survives a missing directory.
	noDirectory := native(t, payments)
	noDirectory.Exports = slices.Delete(noDirectory.Exports, 0, 1)
	r = evaluate(t, exercisePlan(t, noDirectory, native(t, supplyRaw)), at, at)
	if r.Checks[0].Pending != 2 || r.Checks[0].Items[0].Assignee != "operations-registry" || r.Checks[2].Confirmed != 1 {
		t.Fatal("lost coverage or independently verified overage", r.Checks)
	}
}

func TestInspectionApprovalAndReadback(t *testing.T) {
	s := native(t, bundledSupply(t))
	m := native(t, payments)
	m.Exports[4] = replaced(t, m.Exports[4], "16000", "17500")
	p := exercisePlan(t, m, s)
	at := p.Preview().PaymentAt.Add(time.Minute)
	r := evaluate(t, p, at, at)
	benefit := r.Checks[2].Items[0]
	if benefit.Status != "expected" || benefit.Payment == nil || benefit.Payment.GrossMinor != 17500 || benefit.Payment.ExcessMinor != 0 || r.Checks[0].Confirmed != 1 {
		t.Fatal("actual approval was collapsed into a permission change", benefit)
	}
	m.Exports[2] = replaced(t, m.Exports[2], "false", "true")
	r = evaluate(t, exercisePlan(t, m, s), at, at)
	if r.Checks[0].Expected != 2 || r.Checks[2].Expected != 1 {
		t.Fatal("permission grant readback", r.Checks)
	}
	for _, item := range r.Checks[1].Items {
		if item.Status == "expected" {
			t.Fatal("payment approval treated as a software update")
		}
	}
	// A route is chosen by source policy. A preview cannot carry a precomputed verdict.
	s.Exports = append(s.Exports, json.RawMessage(`{"decision":"fixed"}`))
	if _, err := New(encoded(t, s)); err == nil {
		t.Fatal("browser outcome was accepted")
	}
}
