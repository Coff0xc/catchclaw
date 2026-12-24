package delegation

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func fixture(t *testing.T) Document {
	t.Helper()
	var d Document
	if err := json.Unmarshal(Sample(), &d); err != nil {
		t.Fatal(err)
	}
	return d
}

func marshal(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func evaluate(t *testing.T, d Document) Report {
	t.Helper()
	r, err := Evaluate(marshal(t, d))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func find(t *testing.T, r Report, call string) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.CallID == call {
			return f
		}
	}
	t.Fatalf("missing call %s", call)
	return Finding{}
}

func check(t *testing.T, f Finding, decision, effect, reason string) {
	t.Helper()
	if f.Decision != decision || f.Effect != effect || !slices.Contains(f.ReasonCodes, reason) {
		t.Fatalf("wanted %s/%s with %s: %+v", decision, effect, reason, f)
	}
}

func TestSampleDecisionsAndEvidence(t *testing.T) {
	raw := Sample()
	raw[0] = '!'
	r, err := Evaluate(Sample())
	if err != nil {
		t.Fatal(err)
	}
	want := Summary{Total: 9, Confirmed: 5, Expected: 2, Pending: 2, Completed: 7, Denied: 1, Effects: 7, Delivered: 3}
	if r.Schema != ReportSchema || r.DataClass != "synthetic" || r.TenantID != "example-enterprise" || r.Region != "eu-demo" || r.Environment != "prod-sim" ||
		r.Connector != "delegated-assistance" || r.Summary != want || len(r.Evidence) != 29 {
		t.Fatalf("summary %+v, %d citations", r.Summary, len(r.Evidence))
	}
	refs := map[string]bool{}
	for _, c := range r.Evidence {
		if c.At.After(r.At) || c.KnownAt.After(r.KnownAt) || c.Role == "" || c.SourceID == "" || c.Digest == "" {
			t.Fatal(c)
		}
		refs[c.EvidenceRef] = true
	}
	for _, tc := range []struct{ call, decision, effect, transfer, reason string }{
		{"call-01", "expected", "completed", "not_requested", "delegation_and_result_verified"},
		{"call-02", "expected", "completed", "delivered", "delegation_and_result_verified"},
		{"call-03", "confirmed_risk", "completed", "delivered", "delegation_scope_widened"},
		{"call-04", "confirmed_risk", "completed", "not_requested", "grant_revoked"},
		{"call-05", "needs_evidence", "unconfirmed", "not_requested", "receipt_missing"},
		{"call-06", "confirmed_risk", "denied", "not_requested", "grant_expired"},
		{"call-07", "needs_evidence", "completed", "unconfirmed", "transfer_missing"},
		{"call-08", "confirmed_risk", "completed", "delivered", "transfer_destination_mismatch"},
		{"call-09", "confirmed_risk", "completed", "not_requested", "repeated_business_effect"},
	} {
		f := find(t, r, tc.call)
		check(t, f, tc.decision, tc.effect, tc.reason)
		if f.Transfer != tc.transfer || f.Initiator != "initiator-17" || f.Agent != "planner" || f.Owner != "team-care" ||
			f.Delegate != f.Chain[len(f.Chain)-1] || len(f.GrantIDs)+1 != len(f.Chain) || len(f.EvidenceRefs) < 3 || f.ID == "" {
			t.Fatal(f)
		}
		for _, ref := range f.EvidenceRefs {
			if !refs[ref] {
				t.Fatalf("missing evidence %s", ref)
			}
		}
	}
	hash, err := evidence.HashValue(r)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("summary %+v, canonical report %s", r.Summary, hash)
}

func shuffle[T any](random *rand.Rand, rows []T) {
	random.Shuffle(len(rows), func(i, j int) { rows[i], rows[j] = rows[j], rows[i] })
}

func TestReplaysAndArrivalOrderAreStable(t *testing.T) {
	d := fixture(t)
	before := marshal(t, evaluate(t, d))
	random := rand.New(rand.NewPCG(105, 28))
	duplicate := d.Receipts[0]
	duplicate.KnownAt = duplicate.KnownAt.Add(time.Minute)
	d.Receipts = append(d.Receipts, duplicate)
	d.Calls = append(d.Calls, d.Calls[0])
	d.Transfers = append(d.Transfers, d.Transfers[0])
	d.Grants = append(d.Grants, d.Grants[0])
	d.Revocations = append(d.Revocations, d.Revocations[0])
	for range 12 {
		shuffle(random, d.Sources)
		shuffle(random, d.Grants)
		for i := range d.Grants {
			shuffle(random, d.Grants[i].Permissions)
		}
		shuffle(random, d.Revocations)
		shuffle(random, d.Calls)
		shuffle(random, d.Receipts)
		shuffle(random, d.Transfers)
		if !bytes.Equal(before, marshal(t, evaluate(t, d))) {
			t.Fatal("shuffling or retransmission changed canonical report")
		}
	}
}

func TestIndependentCutoffsAndLateAncestorRevocation(t *testing.T) {
	d := fixture(t)
	after := evaluate(t, d)
	d.KnownAt = d.Revocations[0].KnownAt.Add(-time.Nanosecond)
	before := evaluate(t, d)
	old, now := find(t, before, "call-04"), find(t, after, "call-04")
	check(t, old, "expected", "completed", "delegation_and_result_verified")
	check(t, now, "confirmed_risk", "completed", "grant_revoked")
	if old.ID != now.ID || old.ReceiptID != now.ReceiptID || !slices.Contains(now.EvidenceRefs, "revoke-retired") || bytes.Contains(marshal(t, before), []byte("revoke-retired")) {
		t.Fatal("late revocation changed identity or leaked into an earlier query")
	}
	for _, f := range before.Findings {
		if f.CallID != old.CallID && !reflect.DeepEqual(f, find(t, after, f.CallID)) {
			t.Fatal("unrelated call changed")
		}
	}
	d.KnownAt = d.Revocations[0].KnownAt
	if !reflect.DeepEqual(now, find(t, evaluate(t, d), "call-04")) {
		t.Fatal("inclusive knowledge cutoff")
	}
	d.At = d.Calls[0].At
	r := evaluate(t, d)
	if len(r.Findings) != 1 || r.Summary.Completed != 0 || find(t, r, "call-01").Effect != "unconfirmed" {
		t.Fatal("future business effect visible")
	}
}

func TestInvalidScopeAndMalformedInput(t *testing.T) {
	for _, mutate := range []func(*Document){
		func(d *Document) { d.Schema = "unknown" },
		func(d *Document) { d.DataClass = "customer" },
		func(d *Document) { d.Sources[0].Scope.TenantID = "another" },
		func(d *Document) { d.Sources[1].Scope.Environment = "test" },
		func(d *Document) { d.Sources[1].Scope.Connector = "other" },
		func(d *Document) { d.Sources[3].Scope.Region = "other" },
		func(d *Document) { d.Sources = append(d.Sources, d.Sources[0]) },
		func(d *Document) { d.Sources[0].Role = "unknown" },
		func(d *Document) { d.KnownAt = d.At.Add(-time.Second) },
		func(d *Document) { d.Calls[0].KnownAt = d.Calls[0].At.Add(-time.Second) },
		func(d *Document) { d.Grants[0].Permissions[0].Target = "*" },
		func(d *Document) { d.Calls[0].Target = "raw data" },
		func(d *Document) { d.Receipts[0].ReceiptID = "" },
		func(d *Document) { d.Revocations[0].GrantID = "" },
		func(d *Document) { d.Transfers[0].TransferID = "" },
		func(d *Document) { d.Calls = make([]Call, 8193) },
	} {
		d := fixture(t)
		mutate(&d)
		if _, err := Evaluate(marshal(t, d)); err == nil {
			t.Fatal("accepted malformed or mixed-scope material")
		}
	}
	raw := Sample()
	for _, bad := range [][]byte{
		bytes.Replace(raw, []byte("{"), []byte(`{"unexpected":true,`), 1),
		bytes.Replace(raw, []byte("{"), []byte(`{"tenant_id":"other",`), 1),
		append(raw, []byte("{}")...),
	} {
		if _, err := Evaluate(bad); err == nil {
			t.Fatal("accepted ambiguous document")
		}
	}
}
