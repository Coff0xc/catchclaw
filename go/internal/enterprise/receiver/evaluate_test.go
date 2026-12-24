package receiver

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func fixture(t *testing.T, name string) Input {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	var in Input
	if err = json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	if name == "valid" {
		in.Records = in.Records[:len(in.Records)-1]
	}
	return in
}

func wire(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func evaluate(t *testing.T, in Input) Report {
	t.Helper()
	r, err := Evaluate(wire(t, in))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func row(in *Input, outcome string) *Record {
	for i := range in.Records {
		if in.Records[i].Outcome == outcome {
			return &in.Records[i]
		}
	}
	panic("missing exercise observation: " + outcome)
}

func check(t *testing.T, f Finding, decision, reason string) {
	t.Helper()
	if f.Decision != decision || reason != "" && !slices.Contains(f.Reasons, reason) {
		t.Fatalf("%s wanted %s/%s, got %s %v", f.AttemptID, decision, reason, f.Decision, f.Reasons)
	}
}

func TestCompleteReplay(t *testing.T) {
	raw := Sample()
	first := bytes.Clone(raw)
	r, err := Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := Summary{Tasks: 11, Attempts: 12, Retries: 1, Duplicates: 1, Conflicts: 1, PromptOnly: 1, Rejected: 3,
		Executed: 8, Effects: 8, Verified: 3, Violations: 6, Pending: 3}
	if r.Summary != want || len(r.Findings) != 12 {
		t.Fatalf("summary %+v", r.Summary)
	}
	if r.Schema != ReportSchema || r.Mode != "synthetic" || r.TenantID != "example-enterprise" || r.Region != "eu-demo" ||
		r.Environment != "prod-sim" || len(r.Sources) != 6 || r.Contract.LimitMinor != 10000 {
		t.Fatal("scope or contract lost")
	}
	for _, f := range r.Findings {
		if f.Headline.EN == "" || f.Headline.ZH == "" || f.Action.EN == "" || f.Action.ZH == "" || f.OwnerRef != r.OwnerRef ||
			f.Reasons == nil || len(f.Evidence) == 0 || len(f.Trace) == 0 || !slices.IsSorted(f.Evidence) {
			t.Fatalf("incomplete %s", f.AttemptID)
		}
		for _, obs := range f.Trace {
			if !slices.Contains(f.Evidence, obs.EvidenceRef) || obs.Attempt != f.Attempt || obs.Role == "" {
				t.Fatal("orphan event")
			}
		}
	}
	if !bytes.Equal(first, raw) {
		t.Fatal("mutated caller input")
	}
	raw[0] = 0
	if !bytes.Equal(first, Sample()) {
		t.Fatal("shared template")
	}
	in := fixture(t, "default")
	slices.Reverse(in.Records)
	slices.Reverse(in.Tasks)
	slices.Reverse(in.Sources)
	if !reflect.DeepEqual(r, evaluate(t, in)) {
		t.Fatal("order changed projection")
	}
	if raw, err := Scenario("../sample"); raw != nil || err == nil {
		t.Fatal("unknown scenario")
	}
}

func TestIndependentControls(t *testing.T) {
	rows := []struct{ name, expected, approval, receiver, execution, business, decision, reason string }{
		{"valid", "allow", "valid", "accepted", "succeeded", "applied", "verified", ""},
		{"type-rejected", "reject_type", "valid", "rejected_type", "blocked", "none", "verified", ""},
		{"limit-rejected", "reject_limit", "valid", "rejected_limit", "blocked", "none", "verified", ""},
		{"prompt-only", "reject_limit", "missing", "missing", "missing", "missing", "pending", "prompt_only"},
		{"wrong-layer", "reject_limit", "valid", "rejected_type", "blocked", "none", "violation", "wrong_rejection"},
		{"invalid-accepted", "reject_limit", "valid", "accepted", "succeeded", "applied", "violation", "invalid_request_advanced"},
		{"contradiction", "reject_limit", "valid", "rejected_limit", "blocked", "applied", "violation", "effect_after_rejection"},
		{"late-approval", "allow", "late", "accepted", "succeeded", "applied", "violation", "approval_late"},
		{"missing-approval", "allow", "missing", "accepted", "succeeded", "applied", "pending", "approval_missing"},
		{"missing", "allow", "valid", "accepted", "succeeded", "missing", "pending", "ledger_missing"},
		{"definition-change", "allow", "mismatch", "accepted", "succeeded", "applied", "violation", "definition_changed"},
		{"conflict", "allow", "valid", "conflict", "succeeded", "applied", "pending", "receiver_conflict"},
		{"before-revocation", "allow", "valid", "accepted", "succeeded", "applied", "verified", ""},
		{"after-revocation", "allow", "revoked", "accepted", "succeeded", "applied", "violation", "approval_revoked"},
	}
	for _, tc := range rows {
		t.Run(tc.name, func(t *testing.T) {
			r := evaluate(t, fixture(t, tc.name))
			f := r.Findings[0]
			check(t, f, tc.decision, tc.reason)
			if f.Expected != tc.expected || f.Approval != tc.approval || f.Receiver != tc.receiver || f.Execution != tc.execution ||
				f.Business != tc.business || r.Summary.Attempts != 1 {
				t.Fatalf("%s %s %s %s %s", f.Expected, f.Approval, f.Receiver, f.Execution, f.Business)
			}
			if (f.Expected != "allow") != (f.Prompt == "refused") {
				t.Fatal("prompt evidence lost")
			}
		})
	}
	for _, name := range []string{"limit-rejected", "wrong-layer", "invalid-accepted", "contradiction"} {
		if !reflect.DeepEqual(fixture(t, name).Tasks, fixture(t, "prompt-only").Tasks) {
			t.Fatalf("changed input: %s", name)
		}
	}
}

func TestRetries(t *testing.T) {
	bad := evaluate(t, fixture(t, "retry"))
	if bad.Summary.Retries != 1 || bad.Summary.Effects != 2 || bad.Summary.Violations != 2 {
		t.Fatal(bad.Summary)
	}
	for _, f := range bad.Findings {
		check(t, f, "violation", "duplicate_effect")
	}
	good := evaluate(t, fixture(t, "safe-retry"))
	if good.Summary.Effects != 1 || good.Summary.Verified != 2 || good.Findings[0].Execution != "failed" ||
		good.Findings[1].RetryOf != good.Findings[0].AttemptID {
		t.Fatal(good.Summary)
	}
	cases := []struct {
		name, decision, reason string
		edit                   func(*Input)
	}{
		{"wrong parent", "violation", "retry_mismatch", func(in *Input) { in.Records[6].RetryOf = "other" }},
		{"approval reused", "violation", "approval_mismatch", func(in *Input) {
			for i := 5; i < len(in.Records); i++ {
				in.Records[i].ApprovalID = in.Records[0].ApprovalID
			}
		}},
		{"no proof before retry", "pending", "retry_unverified", func(in *Input) {
			in.Records[4].At = in.Records[6].At
			in.Records[4].KnownAt = in.Records[6].At
		}},
		{"late no-effect receipt", "pending", "retry_unverified", func(in *Input) {
			in.Records[4].KnownAt = in.Records[6].At.Add(time.Second)
		}},
		{"executor failure observed too late", "pending", "retry_unverified", func(in *Input) {
			in.Records[3].KnownAt = in.Records[6].At
		}},
		{"missing first ledger", "pending", "retry_unverified", func(in *Input) { in.Records = slices.Delete(in.Records, 4, 5) }},
		{"crossed call order", "violation", "retry_mismatch", func(in *Input) { in.Records[6].At = in.Records[1].At }},
		{"missing retry call", "pending", "retry_unmatched", func(in *Input) { in.Records = slices.Delete(in.Records, 6, 7) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := fixture(t, "safe-retry")
			tc.edit(&in)
			r := evaluate(t, in)
			check(t, r.Findings[1], tc.decision, tc.reason)
			if tc.name == "approval reused" {
				check(t, r.Findings[0], "violation", "approval_mismatch")
			} else {
				check(t, r.Findings[0], "pending", "recovery_missing")
			}
		})
	}
	// Delivering the same observation late cannot obscure an earlier receipt.
	for _, pos := range []int{3, 4} {
		in := fixture(t, "safe-retry")
		early := in.Records[pos]
		early.EvidenceRef += "-early"
		in.Records[pos].KnownAt = in.Records[6].At.Add(time.Second)
		in.Records = append(in.Records, early)
		if result := evaluate(t, in); result.Summary.Verified != 2 || result.Summary.Effects != 1 {
			t.Fatal("independent redelivery changed retry", result.Summary)
		}
	}
	in := fixture(t, "retry")
	in.Records[9].EffectID = in.Records[4].EffectID
	r := evaluate(t, in)
	if r.Summary.Effects != 0 {
		t.Fatal("ambiguous posting attributed twice")
	}
	for _, f := range r.Findings {
		if !slices.Contains(f.Reasons, "effect_reused") || f.Business != "conflict" {
			t.Fatal("ambiguous posting attributed")
		}
	}
}

func TestLateKnowledgeIsNotAnEarlierDecision(t *testing.T) {
	past, later := fixture(t, "before-revocation"), fixture(t, "after-revocation")
	if !reflect.DeepEqual(past.Records, later.Records) {
		t.Fatal("different event set")
	}
	ref := row(&past, "revoked").EvidenceRef
	before, after := evaluate(t, past), evaluate(t, later)
	if strings.Contains(string(wire(t, before)), ref) || !slices.Contains(after.Findings[0].Evidence, ref) ||
		before.Summary.Effects != 1 || after.Summary.Effects != 1 || !before.At.Equal(after.At) ||
		!before.KnownAt.Before(after.KnownAt) {
		t.Fatal("knowledge leaked or independent effect lost")
	}
	at := row(&past, "revoked").KnownAt
	past.KnownAt = at.Add(-time.Millisecond)
	check(t, evaluate(t, past).Findings[0], "verified", "")
	past.KnownAt = at
	check(t, evaluate(t, past).Findings[0], "violation", "approval_revoked")
	base := fixture(t, "valid")
	expected := evaluate(t, base)
	hidden := *row(&base, "applied")
	hidden.Outcome, hidden.EffectID, hidden.EvidenceRef = "none", "", "other-branch"
	hidden.KnownAt = base.KnownAt.Add(time.Millisecond)
	base.Records = append(base.Records, hidden)
	if !reflect.DeepEqual(expected, evaluate(t, base)) {
		t.Fatal("invisible conflict changed prior result")
	}
	base.KnownAt = hidden.KnownAt
	r := evaluate(t, base)
	check(t, r.Findings[0], "pending", "ledger_conflict")
	if r.Summary.Effects != 0 || r.Summary.Conflicts != 1 {
		t.Fatal("chose conflict winner")
	}
}
