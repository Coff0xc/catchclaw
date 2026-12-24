package delegation

import (
	"slices"
	"testing"
	"time"
)

func TestComparePreservesCutoffsAndOriginalReport(t *testing.T) {
	d := fixture(t)
	d.Grants[0].Permissions = append(d.Grants[0].Permissions, d.Grants[0].Permissions...)
	now := evaluate(t, d)
	r, err := Compare(marshal(t, d))
	if err != nil || string(marshal(t, r.Report)) != string(marshal(t, now)) || len(r.Changes) != 1 || r.Changes[0].ID != find(t, now, "call-04").ID {
		t.Fatal("comparison changed current result", err, r.Changes)
	}
	slices.Reverse(d.Grants)
	slices.Reverse(d.Calls)
	r2, err := Compare(marshal(t, d))
	if err != nil || string(marshal(t, r)) != string(marshal(t, r2)) {
		t.Fatal("order-sensitive comparison")
	}
	d.KnownAt = d.At
	same, err := Compare(marshal(t, d))
	if err != nil || len(same.Changes) > 0 || find(t, same.Report, "call-04").Decision != "expected" {
		t.Fatal("future evidence entered original result")
	}
	d.KnownAt = d.At.Add(-time.Minute)
	if _, err := Compare(marshal(t, d)); err == nil {
		t.Fatal("accepted invalid cutoff")
	}
	if _, err := Compare([]byte("[")); err == nil {
		t.Fatal("malformed evidence")
	}
}

func TestCompareIdentifiesNewCallsAndLateEffects(t *testing.T) {
	d := fixture(t)
	for i := range d.Calls {
		if d.Calls[i].CallID == "call-05" {
			d.Calls[i].KnownAt = d.KnownAt
		}
	}
	for i := range d.Transfers {
		if d.Transfers[i].CallID == "call-02" {
			d.Transfers[i].KnownAt = d.KnownAt
		}
	}
	r, err := Compare(marshal(t, d))
	if err != nil || len(r.Changes) != 3 {
		t.Fatal(err, r.Changes)
	}
	if r.Changes[0].ID != find(t, r.Report, "call-02").ID || r.Changes[0].PriorTransfer != "unconfirmed" || r.Changes[2].PriorDecision != "" {
		t.Fatal(r.Changes)
	}
}
