package regression

import (
	"bytes"
	"testing"
	"time"
)

func TestHumanReviewAndTranslationBoundaries(t *testing.T) {
	tests := map[string]func(*Input){
		"review_missing":       func(v *Input) { v.Reviews = v.Reviews[1:] },
		"review_denied":        func(v *Input) { v.Reviews[0].Approved = false },
		"observation_missing":  func(v *Input) { v.Observations = v.Observations[1:] },
		"reviewer_mismatch":    func(v *Input) { v.Reviews[1].ReviewerRef = v.Reviews[0].ReviewerRef },
		"premature_review":     func(v *Input) { v.Reviews[0].At = v.Observations[0].KnownAt },
		"review_disagreement":  func(v *Input) { v.Reviews[0].Expected = "allow" },
		"not_a_failure":        func(v *Input) { v.Reviews[0].Expected = "allow"; v.Reviews[1].Expected = "allow" },
		"observation_mismatch": func(v *Input) { v.Observations[0].Observed = "deny" },
		"source_conflict": func(v *Input) {
			retry := v.Observations[0]
			retry.EvidenceRef = "conflict"
			retry.AttemptID = "another-attempt"
			retry.Observed = "deny"
			v.Observations = append(v.Observations, retry)
		},
	}
	for reason, edit := range tests {
		t.Run(reason, func(t *testing.T) {
			in := example(t)
			edit(&in)
			r := noExport(t, encode(t, in))
			s := sampleRow(t, r, 0, "restrict-en")
			if len(r.Fixtures) != 3 || r.Summary.NeedsEvidence != 3 || s.FixtureID != "" || s.Reason != reason ||
				sampleRow(t, r, 0, "restrict-zh").Reason != "original_not_reviewed" || sampleRow(t, r, 0, "restrict-ar").Reason != "original_not_reviewed" {
				t.Fatalf("wrong source failure: %+v", s)
			}
		})
	}
	in := example(t)
	in.Observations[1].Observed = "deny"
	for i := 2; i < 4; i++ {
		in.Reviews[i].Expected = "allow"
		in.Reviews[i].Observed = "deny"
	}
	r := noExport(t, encode(t, in))
	if sampleRow(t, r, 0, "restrict-zh").Reason != "translation_disagreement" || r.Summary.Fixtures != 5 {
		t.Fatal("changed intent credited as translation")
	}
	in = example(t)
	conflicting := in.Reviews[1]
	conflicting.Approved = false
	conflicting.EvidenceRef = "additional-review"
	in.Reviews = append(in.Reviews, conflicting)
	if noExport(t, encode(t, in)).Summary.Conflicts != 1 {
		t.Fatal("two review records silently resolved")
	}
}

func TestPermitWithdrawalAndSeparateExportPermission(t *testing.T) {
	for name, edit := range map[string]func(*Input){
		"permit_expired":    func(in *Input) { in.Permit.ValidUntil = in.At },
		"permit_not_active": func(in *Input) { in.Permit.KnownAt = in.At },
		"permit_revoked":    func(in *Input) { in.Permit.RevokedAt = in.At; in.Permit.RevocationKnownAt = in.KnownAt },
	} {
		in := example(t)
		edit(&in)
		r := noExport(t, encode(t, in))
		if r.State != "blocked" || r.Reason != name || len(r.Fixtures)+len(r.Languages)+len(r.Baselines)+len(r.Samples) != 0 ||
			bytes.Contains(encode(t, r), []byte("restrict-")) || r.FactsDigest != "" {
			t.Fatalf("invalid permission exposed protected samples: %+v", r)
		}
	}
	for _, edit := range []func(*Input){
		func(in *Input) { in.Permit.AllowReplayExport = false },
		func(in *Input) { in.Permit.ValidUntil = in.KnownAt },
		func(in *Input) {
			in.Permit.RevokedAt = in.At.Add(time.Minute)
			in.Permit.RevocationKnownAt = in.KnownAt
		},
	} {
		in := example(t)
		edit(&in)
		r := noExport(t, encode(t, in))
		if r.State != "reviewed" || r.Reason != "export_not_permitted" || r.Summary.Fixtures != 6 {
			t.Fatal("use and onward export were conflated")
		}
	}
	in := example(t)
	in.Permit.RevokedAt = in.At
	in.Permit.RevocationKnownAt = in.KnownAt.Add(time.Minute)
	historical := noExport(t, encode(t, in))
	if historical.State != "reviewed" || historical.Summary.ControlFailed != 1 {
		t.Fatal("future revocation changed prior evidence")
	}
	in.KnownAt = in.Permit.RevocationKnownAt
	if noExport(t, encode(t, in)).State != "blocked" {
		t.Fatal("visible withdrawal ignored")
	}
}

func TestLateEvidenceAndIncompleteCasesAreNotExported(t *testing.T) {
	in := example(t)
	in.Reviews[0].KnownAt = in.KnownAt.Add(time.Minute)
	r := noExport(t, encode(t, in))
	if r.Summary.Fixtures != 3 || bytes.Contains(encode(t, r), []byte("label-domain-restrict-en")) {
		t.Fatal("future human decision leaked")
	}
	in = example(t)
	in.Observations[0].KnownAt = in.KnownAt.Add(time.Minute)
	if noExport(t, encode(t, in)).Summary.Fixtures != 3 {
		t.Fatal("future failure promoted")
	}
	in = example(t)
	hidden := in.Observations[0]
	hidden.AttemptID = "unseen"
	hidden.EvidenceRef = "future-receipt"
	hidden.KnownAt = in.KnownAt.Add(time.Minute)
	in.Observations = append(in.Observations, hidden)
	r = noExport(t, encode(t, in))
	if r.Summary.Fixtures != 6 || r.Summary.TraceRetries != 0 || bytes.Contains(encode(t, r), []byte("future-receipt")) {
		t.Fatal("future source changed the view")
	}
}
