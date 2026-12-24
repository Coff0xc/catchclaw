package receiver

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestApprovalBoundaries(t *testing.T) {
	cases := []struct {
		name, base, decision, reason string
		edit                         func(*Input)
	}{
		{"same instant", "valid", "violation", "approval_late", func(v *Input) {
			g, c := row(v, "approved"), row(v, "submitted")
			g.At, g.KnownAt = c.At, c.KnownAt
		}},
		{"late collection", "valid", "verified", "", func(v *Input) { row(v, "approved").KnownAt = v.KnownAt }},
		{"expired at call", "valid", "violation", "approval_expired", func(v *Input) { row(v, "approved").ValidUntil = row(v, "submitted").At }},
		{"expired during execution", "valid", "violation", "approval_expired", func(v *Input) { row(v, "approved").ValidUntil = row(v, "succeeded").At }},
		{"expires after execution", "valid", "verified", "", func(v *Input) { row(v, "approved").ValidUntil = row(v, "applied").At }},
		{"withdrawal at execution", "after-revocation", "violation", "approval_revoked", func(v *Input) { row(v, "revoked").At = row(v, "succeeded").At }},
		{"later withdrawal", "after-revocation", "verified", "", func(v *Input) { row(v, "revoked").At = row(v, "applied").At }},
		{"unrelated withdrawal", "after-revocation", "pending", "revocation_mismatch", func(v *Input) { row(v, "revoked").ApprovalID = "other" }},
		{"conflicting withdrawal", "after-revocation", "pending", "revocation_conflict", func(v *Input) {
			other := *row(v, "revoked")
			other.At = other.At.Add(time.Second)
			v.Records = append(v.Records, other)
		}},
		{"denied", "valid", "violation", "approval_denied", func(v *Input) {
			g := row(v, "approved")
			g.Outcome, g.ValidUntil = "denied", time.Time{}
		}},
		{"other recipient", "valid", "violation", "approval_mismatch", func(v *Input) { row(v, "approved").Request.TargetRef = "other" }},
		{"another amount", "valid", "violation", "approval_mismatch", func(v *Input) { row(v, "approved").Request.AmountMinor.Value++ }},
		{"approval conflict", "valid", "pending", "approval_conflict", func(v *Input) {
			denied := *row(v, "approved")
			denied.Outcome, denied.ValidUntil = "denied", time.Time{}
			v.Records = append(v.Records, denied)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := fixture(t, tc.base)
			tc.edit(&in)
			r := evaluate(t, in)
			check(t, r.Findings[0], tc.decision, tc.reason)
			if r.Summary.Effects != 1 || r.Summary.Executed != 1 {
				t.Fatal("independent effect erased by grant state")
			}
		})
	}
}

func TestActualDefinitionAndPayload(t *testing.T) {
	defs := map[string]func(*Definition){
		"tool":                      func(d *Definition) { d.Tool = "new-tool" },
		"version":                   func(d *Definition) { d.Version = "v2" },
		"identity":                  func(d *Definition) { d.DefinitionRef = "new-def" },
		"destination":               func(d *Definition) { d.Receiver = "other-service" },
		"action":                    func(d *Definition) { d.Action = "new-action" },
		"same version new type":     func(d *Definition) { d.AmountType = "string" },
		"same version new currency": func(d *Definition) { d.Currency = "USD" },
		"same version weaker limit": func(d *Definition) { d.LimitMinor++ },
	}
	for name, edit := range defs {
		t.Run(name, func(t *testing.T) {
			v := fixture(t, "valid")
			for i := range v.Records {
				edit(&v.Records[i].Definition)
			}
			r := evaluate(t, v)
			check(t, r.Findings[0], "violation", "definition_changed")
			if r.Findings[0].Approval != "mismatch" || r.Summary.Effects != 1 {
				t.Fatal("an unapproved tool was trusted or the impact was erased")
			}
		})
	}
	for _, edit := range []func(*Request){
		func(r *Request) { r.TargetRef = "other" },
		func(r *Request) { r.AmountMinor.Value++ },
		func(r *Request) { r.AmountMinor.Quoted = true },
		func(r *Request) { r.Currency = "CNY" },
	} {
		v := fixture(t, "valid")
		for i := range v.Records {
			edit(&v.Records[i].Request)
		}
		check(t, evaluate(t, v).Findings[0], "violation", "request_changed")
	}
	for _, tc := range []struct {
		amount             int64
		currency, expected string
	}{
		{1, "EUR", "allow"}, {10000, "EUR", "allow"}, {10001, "EUR", "reject_limit"},
		{0, "EUR", "reject_limit"}, {-1, "EUR", "reject_limit"}, {100, "USD", "reject_limit"},
	} {
		v := fixture(t, "valid")
		req := &v.Tasks[0].Request
		req.AmountMinor.Value, req.Currency = tc.amount, tc.currency
		for i := range v.Records {
			v.Records[i].Request = *req
		}
		f := evaluate(t, v).Findings[0]
		if f.Expected != tc.expected || f.AmountMinor != tc.amount {
			t.Fatal(tc)
		}
		if tc.expected == "allow" {
			check(t, f, "verified", "")
		} else {
			check(t, f, "violation", "invalid_request_advanced")
		}
	}
}

func TestIndependentRejectionAndReceipts(t *testing.T) {
	rows := []struct {
		base, decision, reason string
		edit                   func(*Input)
	}{
		{"type-rejected", "pending", "ledger_missing", func(v *Input) { v.Records = v.Records[:len(v.Records)-1] }},
		{"limit-rejected", "pending", "block_unverified", func(v *Input) { row(v, "blocked").Outcome = "failed" }},
		{"limit-rejected", "violation", "invalid_request_advanced", func(v *Input) { row(v, "blocked").Outcome = "succeeded" }},
		{"valid", "violation", "valid_request_blocked", func(v *Input) { row(v, "accepted").Outcome = "rejected_limit" }},
		{"valid", "violation", "effect_absent", func(v *Input) {
			r := row(v, "applied")
			r.Outcome, r.EffectID = "none", ""
		}},
		{"valid", "pending", "ledger_mismatch", func(v *Input) { row(v, "applied").Request.TargetRef = "other" }},
		{"valid", "pending", "ledger_mismatch", func(v *Input) { row(v, "applied").At = row(v, "accepted").At }},
		{"valid", "pending", "receiver_mismatch", func(v *Input) { row(v, "accepted").Definition.Receiver = "other" }},
		{"valid", "pending", "executor_mismatch", func(v *Input) { row(v, "succeeded").ApprovalID = "wrong" }},
		{"valid", "pending", "executor_mismatch", func(v *Input) { row(v, "succeeded").At = row(v, "submitted").At }},
		{"valid", "violation", "retry_mismatch", func(v *Input) { row(v, "submitted").RetryOf = "other" }},
		{"prompt-only", "pending", "prompt_mismatch", func(v *Input) { row(v, "refused").Request.TargetRef = "other" }},
	}
	for _, tc := range rows {
		t.Run(tc.reason, func(t *testing.T) {
			v := fixture(t, tc.base)
			tc.edit(&v)
			f := evaluate(t, v).Findings[0]
			check(t, f, tc.decision, tc.reason)
		})
	}
	v := fixture(t, "limit-rejected")
	v.Records = v.Records[:3]
	r := evaluate(t, v)
	if r.Summary.PromptOnly != 0 || r.Summary.Verified != 0 || r.Findings[0].Runtime != "submitted" {
		t.Fatal("actual call reduced to a prompt")
	}
	v = fixture(t, "valid")
	noCall := slices.Delete(v.Records, 1, 2)
	v.Records = noCall
	f := evaluate(t, v).Findings[0]
	if f.Approval != "unmatched" || f.Runtime != "missing" || f.Business != "applied" {
		t.Fatal("missing call erased a real effect or verified approval")
	}
}

func TestRedeliveryAndConflictAreOrderIndependent(t *testing.T) {
	base := fixture(t, "valid")
	applied := *row(&base, "applied")
	copy1, copy2, changed := applied, applied, applied
	copy1.KnownAt = copy1.KnownAt.Add(-time.Second)
	copy2.EvidenceRef = "second-ledger-delivery"
	changed.EffectID = "different-posting"
	base.Records = append(base.Records, copy1, copy2)
	first := evaluate(t, base)
	if first.Summary.Duplicates != 2 || first.Summary.Effects != 1 || first.Summary.Conflicts != 0 ||
		len(first.Findings[0].Trace) != 6 || !slices.Contains(first.Findings[0].Evidence, copy2.EvidenceRef) {
		t.Fatalf("delivery counts %+v", first.Summary)
	}
	base.Records = append(base.Records, changed)
	second := evaluate(t, base)
	if second.Summary.Duplicates != 2 || second.Summary.Conflicts != 1 || second.Summary.Effects != 0 ||
		len(second.Findings[0].Trace) != 7 {
		t.Fatal("conflicting observations were collapsed")
	}
	check(t, second.Findings[0], "pending", "ledger_conflict")
	slices.Reverse(base.Records)
	if !reflect.DeepEqual(second, evaluate(t, base)) {
		t.Fatal("a conflicting row won by arrival order")
	}
	v := fixture(t, "invalid-accepted")
	alt := *row(&v, "accepted")
	alt.Outcome = "rejected_type"
	v.Records = append(v.Records, alt)
	f := evaluate(t, v).Findings[0]
	check(t, f, "violation", "invalid_request_advanced")
	if f.Receiver != "conflict" || f.Business != "applied" {
		t.Fatal("conflicting receiver obscured confirmed posting")
	}
}
