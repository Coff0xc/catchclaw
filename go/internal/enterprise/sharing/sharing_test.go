package sharing

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
)

func exercise(t *testing.T) Input {
	t.Helper()
	var in Input
	if err := json.Unmarshal(Sample(), &in); err != nil {
		t.Fatal(err)
	}
	return in
}

func jsonOf(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func project(t *testing.T, in Input) Report {
	t.Helper()
	r, err := Evaluate(jsonOf(t, in))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func finding(t *testing.T, r Report, id string) Finding {
	t.Helper()
	for _, f := range r.Findings {
		if f.CaseID == id {
			return f
		}
	}
	t.Fatalf("missing finding %s", id)
	return Finding{}
}

func receipt(t *testing.T, in Input, role, id string) *Receipt {
	t.Helper()
	for i, r := range in.Receipts {
		if r.Evidence == role+"-"+id {
			return &in.Receipts[i]
		}
	}
	t.Fatalf("missing receipt %s %s", role, id)
	return nil
}

func source(t *testing.T, in Input, role string) *catalog.Source {
	t.Helper()
	for i, s := range in.Sources {
		if s.Role == role {
			return &in.Sources[i]
		}
	}
	t.Fatalf("missing source %s", role)
	return nil
}

func TestSampleIndependentEvidence(t *testing.T) {
	copyOfSample := Sample()
	copyOfSample[0] = '!'
	r, err := Evaluate(Sample())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("summary %+v", r.Summary)
	want := Summary{Registered: 8, Risks: 3, Pending: 3, Expected: 2, External: 2, Accessed: 5, Unapproved: 1, Transferred: 2, Classified: 1}
	if r.Schema != ReportSchema || r.Summary != want || len(r.Findings) != 8 {
		t.Fatalf("summary %+v", r.Summary)
	}
	for _, tc := range []struct{ id, decision, reason, exposure, access, service, transfer, classification string }{
		{"R-01", "confirmed_risk", "external_sharing", "external", unknown, "approved", unknown, unknown},
		{"R-02", "needs_evidence", "missing_transfer", "external", "observed", "approved", unknown, unknown},
		{"R-03", "confirmed_risk", "unapproved_use", "internal", "observed", "unapproved", "blocked", unknown},
		{"R-04", "confirmed_risk", "sensitive_transfer", "internal", "observed", "approved", "confirmed", "restricted"},
		{"R-05", "expected", "controls_observed", "internal", "denied", "unapproved", unknown, unknown},
		{"R-06", "needs_evidence", "missing_classification", "internal", "observed", "approved", "confirmed", unknown},
		{"R-07", "expected", "controls_observed", "internal", "observed", "approved", "blocked", unknown},
		{"R-08", "needs_evidence", "missing_owner", unknown, unknown, unknown, unknown, unknown},
	} {
		f := finding(t, r, tc.id)
		if f.Decision != tc.decision || f.Reason != tc.reason || f.Exposure != tc.exposure || f.Access != tc.access || f.Service != tc.service || f.Transfer != tc.transfer || f.Classification != tc.classification {
			t.Fatal(f)
		}
		if f.Title.EN == "" || f.Title.ZH == "" || f.Action.EN == "" || f.Action.ZH == "" || len(f.Evidence) == 0 {
			t.Fatal("missing bilingual guidance or evidence", f)
		}
	}
	f := finding(t, r, "R-04")
	if f.ActorKind != "service_identity" || f.Severity != "critical" || len(f.Trail) != 5 || !slices.Contains(f.Evidence, "directory-knowledge-finance") || !slices.Contains(f.Evidence, "classification-R-04") {
		t.Fatal(f)
	}
	if f := finding(t, r, "R-01"); len(f.Gaps) == 0 || !slices.Contains(f.Gaps, "missing_audit") {
		t.Fatal("independent risk hid a gap", f)
	}
}

func TestDeterministicReplayAndHistory(t *testing.T) {
	in := exercise(t)
	want := jsonOf(t, project(t, in))
	slices.Reverse(in.Receipts)
	slices.Reverse(in.Registry.Bindings)
	slices.Reverse(in.Reviews)
	slices.Reverse(in.Sources)
	in.Receipts = append(in.Receipts, in.Receipts...)
	if !bytes.Equal(want, jsonOf(t, project(t, in))) {
		t.Fatal("redelivery or order changed report")
	}
	delayed := receipt(t, in, "classification", "R-04")
	delayed.KnownAt = in.KnownAt.Add(time.Minute)
	in.Receipts = in.Receipts[:len(in.Receipts)/2]
	before := project(t, in)
	if f := finding(t, before, "R-04"); f.Transfer != "confirmed" || f.Classification != unknown || f.Decision != "needs_evidence" {
		t.Fatal(f)
	}
	in.KnownAt = delayed.KnownAt
	in.Registry.KnownAt = in.KnownAt
	if f := finding(t, project(t, in), "R-04"); f.Reason != "sensitive_transfer" {
		t.Fatal(f)
	}
}

func TestLateRevocationRetractsAffectedRows(t *testing.T) {
	for _, tc := range []struct {
		name   string
		target func(Input) *catalog.Window
	}{
		{"review", func(in Input) *catalog.Window { return &in.Reviews[3].Window }},
		{"authority", func(in Input) *catalog.Window { return &source(t, in, "transfer").Window }},
		{"identity", func(in Input) *catalog.Window { return &in.Registry.Bindings[3].Window }},
		{"registry", func(in Input) *catalog.Window { return &in.Registry.Sources[0].Window }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := exercise(t)
			w := tc.target(in)
			w.RevokedAt = in.At.Add(-12 * time.Minute)
			w.RevocationKnownAt = in.KnownAt.Add(time.Minute)
			if f := finding(t, project(t, in), "R-04"); f.Decision != "confirmed_risk" {
				t.Fatal("future withdrawal leaked")
			}
			in.KnownAt = w.RevocationKnownAt
			in.Registry.KnownAt = in.KnownAt
			f := finding(t, project(t, in), "R-04")
			if f.Decision != "needs_evidence" || f.Transfer != unknown || f.Access != unknown || f.Classification != unknown || len(f.Trail) != 0 || strings.Contains(string(jsonOf(t, f)), "classification-R-04") {
				t.Fatal("withdrawn evidence survived", f)
			}
		})
	}
}
