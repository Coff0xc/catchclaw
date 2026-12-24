package sharing

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestRejectUnsafeOrAmbiguousSharingInput(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*testing.T, *Input)
	}{
		{"invalid schema", func(t *testing.T, in *Input) { in.Schema = ReportSchema }},
		{"live", func(t *testing.T, in *Input) { in.Mode = "production" }},
		{"foreign registry", func(t *testing.T, in *Input) { in.Registry.TenantID = "other" }},
		{"mismatched snapshot", func(t *testing.T, in *Input) { in.Registry.At = in.At.Add(-time.Minute) }},
		{"invalid registry", func(t *testing.T, in *Input) { in.Registry.Sources[0].Role = "forged" }},
		{"omitted receipts", func(t *testing.T, in *Input) { in.Receipts = nil }},
		{"empty reviews", func(t *testing.T, in *Input) { in.Reviews = nil }},
		{"reused review", func(t *testing.T, in *Input) { in.Reviews = append(in.Reviews, in.Reviews[0]) }},
		{"duplicate operation", func(t *testing.T, in *Input) { in.Reviews[0].OperationRef = in.Reviews[1].OperationRef }},
		{"no end", func(t *testing.T, in *Input) { in.Reviews[0].ValidUntil = time.Time{} }},
		{"orphan withdrawal", func(t *testing.T, in *Input) { in.Reviews[0].RevocationKnownAt = in.At }},
		{"withdrawal without knowledge", func(t *testing.T, in *Input) { in.Reviews[0].RevokedAt = in.At }},
		{"invalid audience", func(t *testing.T, in *Input) { in.Reviews[0].AllowedAudience = "world" }},
		{"unbound source", func(t *testing.T, in *Input) { in.Reviews[0].Asset.SourceID = "" }},
		{"missing authority", func(t *testing.T, in *Input) { in.Sources[0].Authority = "" }},
		{"duplicate source", func(t *testing.T, in *Input) { in.Sources = append(in.Sources, in.Sources[0]) }},
		{"unregistered role", func(t *testing.T, in *Input) { in.Sources[0].Role = "unknown" }},
		{"foreign receipt tenant", func(t *testing.T, in *Input) { in.Receipts[0].TenantID = "other" }},
		{"foreign receipt region", func(t *testing.T, in *Input) { in.Receipts[0].Region = "other" }},
		{"foreign receipt environment", func(t *testing.T, in *Input) { in.Receipts[0].Environment = "other" }},
		{"live receipt", func(t *testing.T, in *Input) { in.Receipts[0].DataClass = "customer" }},
		{"unknown source", func(t *testing.T, in *Input) { in.Receipts[0].SourceID = "not-registered" }},
		{"unknown review", func(t *testing.T, in *Input) { in.Receipts[0].CaseID = "missing" }},
		{"wrong role", func(t *testing.T, in *Input) { receipt(t, *in, "policy", "R-01").State = "confirmed" }},
		{"no expiry", func(t *testing.T, in *Input) { receipt(t, *in, "policy", "R-01").ValidUntil = time.Time{} }},
		{"forged scope", func(t *testing.T, in *Input) { receipt(t, *in, "audit", "R-04").ValidUntil = in.At }},
		{"self-confirmed", func(t *testing.T, in *Input) { r := receipt(t, *in, "transfer", "R-04"); r.AuditRef = r.Evidence }},
		{"receipt body", func(t *testing.T, in *Input) {
			receipt(t, *in, "transfer", "R-04").ContentRef = "DEMO_PRIVATE actual body"
		}},
		{"classification without reference", func(t *testing.T, in *Input) { receipt(t, *in, "classification", "R-04").TransferRef = "" }},
		{"noncanonical classification", func(t *testing.T, in *Input) { receipt(t, *in, "classification", "R-04").State = "unspecified" }},
		{"invalid time", func(t *testing.T, in *Input) { in.Receipts[0].KnownAt = in.Receipts[0].At.Add(-time.Second) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := exercise(t)
			tc.edit(t, &in)
			r, err := Evaluate(jsonOf(t, in))
			if err == nil || len(r.Findings) != 0 || strings.Contains(err.Error(), "DEMO_PRIVATE") {
				t.Fatal("invalid input accepted, echoed, or partially processed")
			}
		})
	}
}

func TestWireLimits(t *testing.T) {
	raw := Sample()
	for i, bad := range [][]byte{
		{0xff}, append(Sample(), []byte("{}")...), bytes.Repeat([]byte(" "), 8*1024*1024+1),
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"Schema"`), 1),
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"schema":"other","schema"`), 1),
		bytes.Replace(raw, []byte(`"schema"`), []byte(`"DEMO_PRIVATE":true,"schema"`), 1),
	} {
		if _, err := Evaluate(bad); err == nil || strings.Contains(err.Error(), "DEMO_PRIVATE") {
			t.Fatalf("accepted or echoed wire case %d", i)
		}
	}
}
