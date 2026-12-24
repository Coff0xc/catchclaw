package provenance

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/acceptance"
)

func input(t *testing.T, name string) Input {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	var v Input
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func run(t *testing.T, v Input) Report {
	t.Helper()
	r, err := Evaluate(encode(t, v))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func export(v *Input, role string) *Export {
	for i := range v.Exports {
		if v.Exports[i].Role == role {
			return &v.Exports[i]
		}
	}
	panic("unknown source")
}

func adjustSource(t *testing.T, v *Input, role string, change func(map[string]any)) {
	t.Helper()
	ex := export(v, role)
	var data map[string]any
	if err := json.Unmarshal(ex.Data, &data); err != nil {
		t.Fatal(err)
	}
	change(data)
	ex.Data = encode(t, data)
}

func reason(t *testing.T, r Report, rule, code string) {
	t.Helper()
	for _, f := range r.Findings {
		if f.Rule == rule && f.Decision != "verified" && slices.Contains(f.Reasons, code) {
			return
		}
	}
	t.Fatalf("%s did not withhold for %s", rule, code)
}

func TestCompleteProjection(t *testing.T) {
	raw := Sample()
	first := bytes.Clone(raw)
	r, err := Evaluate(raw)
	if err != nil {
		t.Fatal(err)
	}
	want := Summary{Packages: 1, Datasets: 2, Aligned: 1, Subjects: 2, Matched: 1, Products: 3, Verified: 6}
	if r.Summary != want || r.Schema != ReportSchema || r.Mode != "synthetic" || r.Build.Signature != "trusted" {
		t.Fatalf("unexpected projection %+v %+v", r.Summary, r.Findings)
	}
	if r.Artifact.Version != "2.0.0" || len(r.Components) != 1 || !slices.Equal(r.Components[0].Origins, []string{"cyclonedx", "spdx", "syft"}) ||
		len(r.Build.Materials) != 2 || r.Build.Builder != approvedBuilder || r.Build.BuildType != approvedProcess || len(r.Sources) != 5 ||
		r.Datasets[0].Purpose == r.Datasets[1].Purpose || r.Datasets[0].Digest == r.Datasets[1].Digest {
		t.Fatal("inventory or material comparison missing")
	}
	if !r.Subjects[0].Matched || r.Subjects[1].Matched || r.Products[0].Status != "affected" || r.Products[1].Status != "fixed" {
		t.Fatal("a second subject or another product version changed the selection")
	}
	for i, f := range r.Findings {
		if f.Rule != "K-B"+string(rune('1'+i)) || f.Decision != "verified" || len(f.Evidence) < 2 || f.Headline.EN == "" ||
			f.Headline.ZH == "" || f.Action.EN == "" || f.Action.ZH == "" || f.Reasons == nil {
			t.Fatal("incomplete evidence view")
		}
	}
	if !bytes.Equal(first, raw) {
		t.Fatal("input changed")
	}
	raw[0] = 0
	if !bytes.Equal(first, Sample()) {
		t.Fatal("sample not isolated")
	}
	in := input(t, "default")
	slices.Reverse(in.Exports)
	if !reflect.DeepEqual(r, run(t, in)) {
		t.Fatal("source order changed results")
	}
	if b, err := Scenario("../sample"); err == nil || b != nil {
		t.Fatal("unknown exercise")
	}
	public := string(encode(t, r))
	for _, secret := range []string{in.Proof.Signature.Value, "resolvedDependencies", "downloadLocation", "externalParameters", "private_key", "public_key"} {
		if strings.Contains(public, secret) {
			t.Fatal("raw source or signature leaked")
		}
	}
}

func TestScenarios(t *testing.T) {
	cases := []struct {
		name, rule, reason, signature string
		verified, pending, violations int
	}{
		{"missing-version", "K-B2", "dataset_version_missing", "trusted", 4, 2, 0},
		{"alias-conflict", "K-B3", "alias_or_digest_conflict", "trusted", 4, 2, 0},
		{"foreign-version", "K-B3", "inventory_alignment_missing", "trusted", 4, 2, 0},
		{"unknown-predicate", "K-B4", "unsupported_predicate", "trusted", 4, 2, 0},
		{"missing-statement", "K-B4", "statement_missing", "mismatch", 4, 2, 0},
		{"other-subject", "K-B4", "subject_binding_unresolved", "trusted", 4, 2, 0},
		{"vex-conflict", "K-B5", "vendor_status_conflict", "trusted", 5, 1, 0},
		{"affected", "K-B5", "vendor_reports_affected", "trusted", 5, 0, 1},
		{"untrusted-builder", "K-B6", "builder_untrusted", "trusted", 5, 1, 0},
		{"missing-material", "K-B6", "materials_unresolved", "trusted", 5, 1, 0},
		{"other-process", "K-B6", "build_process_mismatch", "trusted", 5, 1, 0},
		{"untrusted-key", "K-B6", "proof_untrusted", "untrusted", 5, 1, 0},
		{"missing-proof", "K-B6", "proof_missing", "missing", 5, 1, 0},
		{"expired-proof", "K-B6", "proof_expired", "expired", 5, 1, 0},
		{"scope-mismatch", "K-B6", "proof_mismatch", "mismatch", 5, 1, 0},
		{"tampered", "K-B6", "proof_invalid", "invalid", 5, 1, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			v := input(t, tc.name)
			r := run(t, v)
			s := r.Summary
			if s.Verified != tc.verified || s.Pending != tc.pending || s.Violations != tc.violations || r.Build.Signature != tc.signature {
				t.Fatalf("summary %+v signature %q", s, r.Build.Signature)
			}
			reason(t, r, tc.rule, tc.reason)
			switch tc.name {
			case "alias-conflict":
				if s.Conflicts != 1 || s.Aligned != 0 || r.Components[0].State != "conflict" {
					t.Fatal("merged ambiguous aliases")
				}
			case "foreign-version":
				if len(r.Components) != 2 || r.Components[0].Version != "1.0.0" || r.Components[0].State != "separate" ||
					r.Components[1].Version != "2.0.0" || r.Components[1].State != "pending" {
					t.Fatal("merged distinct releases")
				}
			case "unknown-predicate":
				if s.Matched != 1 || r.Build.Builder != "" || len(r.Build.Materials) != 0 {
					t.Fatal("unknown predicate interpreted")
				}
			case "scope-mismatch":
				if slices.Contains(r.Findings[5].Evidence, v.Proof.EvidenceRef) {
					t.Fatal("borrowed proof from another scope")
				}
			case "vex-conflict":
				if s.Conflicts != 1 || s.Products != 4 || r.Findings[5].Decision != "verified" {
					t.Fatal("lost conflict or contaminated build")
				}
			}
		})
	}
}

func TestCutoffs(t *testing.T) {
	in := input(t, "default")
	base := run(t, in)
	p := in.Proof
	p.KnownAt = in.KnownAt.Add(time.Millisecond)
	past := run(t, in)
	reason(t, past, "K-B6", "proof_missing")
	if slices.Contains(past.Findings[5].Evidence, p.EvidenceRef) {
		t.Fatal("future proof visible")
	}
	in.KnownAt = p.KnownAt
	if run(t, in).Build.Signature != "trusted" {
		t.Fatal("late proof failed")
	}
	in.KnownAt = p.ExpiresAt.Add(-time.Millisecond)
	if run(t, in).Build.Signature != "trusted" {
		t.Fatal("premature expiry")
	}
	in.KnownAt = p.ExpiresAt
	reason(t, run(t, in), "K-B6", "proof_expired")
	in = input(t, "default")
	in.Permit.RevokedAt = in.At
	in.Permit.RevocationKnownAt = in.KnownAt.Add(time.Millisecond)
	if !reflect.DeepEqual(base, run(t, in)) {
		t.Fatal("late withdrawal leaked")
	}
	in.KnownAt = in.Permit.RevocationKnownAt
	if _, err := Evaluate(encode(t, in)); err == nil {
		t.Fatal("expired review authority accepted")
	}
	in = input(t, "default")
	source := export(&in, "in-toto")
	source.KnownAt = in.KnownAt.Add(time.Millisecond)
	hidden := run(t, in)
	if len(hidden.Sources) != 4 || hidden.Build.StatementDigest != "" || hidden.Summary.Subjects != 0 ||
		strings.Contains(string(encode(t, hidden)), source.EvidenceRef) {
		t.Fatal("unavailable statement leaked")
	}
	in.KnownAt = source.KnownAt
	if run(t, in).Summary.Verified != 6 {
		t.Fatal("source did not become visible")
	}
}

func TestModelAndStatementSeparation(t *testing.T) {
	in := input(t, "default")
	first := run(t, in)
	for _, role := range []string{"spdx", "cyclonedx", "syft", "openvex", "in-toto"} {
		c := input(t, "default")
		c.Exports = slices.DeleteFunc(c.Exports, func(x Export) bool { return x.Role == role })
		r := run(t, c)
		if r.Summary.Pending == 0 || r.Summary.Verified == 6 {
			t.Fatal("missing export passed", role)
		}
	}
	noProof := input(t, "default")
	noProof.Exports = []Export{}
	noProof.Proof = nil
	if run(t, noProof).Summary.Pending != 6 {
		t.Fatal("empty coverage verified")
	}
	adjustSource(t, &in, "in-toto", func(d map[string]any) {
		d["predicateType"] = "https://example.invalid/unsupported/v2"
		d["predicate"] = map[string]string{"note": "uninterpreted-value"}
	})
	r := run(t, in)
	if r.Build.StatementDigest == first.Build.StatementDigest || r.Build.Signature != "mismatch" || strings.Contains(string(encode(t, r)), "uninterpreted-value") {
		t.Fatal("unsupported predicate retained authority or exposed body")
	}
	projected, err := acceptance.ParseStatementV1(export(&in, "in-toto").Data)
	if err != nil || !bytes.Contains(projected.RawPredicate, []byte("uninterpreted-value")) {
		t.Fatal("raw statement lost")
	}
}
