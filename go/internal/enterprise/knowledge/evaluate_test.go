package knowledge

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func exampleInput(t *testing.T, name string) Input {
	t.Helper()
	raw, err := Scenario(name)
	if err != nil {
		t.Fatal(err)
	}
	var in Input
	if err := json.Unmarshal(raw, &in); err != nil {
		t.Fatal(err)
	}
	return in
}

func encoded(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func checked(t *testing.T, in Input) Report {
	t.Helper()
	report, err := Evaluate(encoded(t, in))
	if err != nil {
		t.Fatal(err)
	}
	if report.Schema != ReportSchema || report.Mode != "synthetic" || report.Deployment != in.Deployment ||
		!report.At.Equal(in.At) || !report.KnownAt.Equal(in.KnownAt) || report.OwnerRef != in.Policy.OwnerRef ||
		report.Summary.Paths != len(in.Paths) || report.Summary.Calls != len(report.Findings) ||
		report.Summary.Calls != report.Summary.Verified+report.Summary.Violations+report.Summary.Pending {
		t.Fatal("incomplete report scope or totals")
	}
	for _, f := range report.Findings {
		if f.Headline.EN == "" || f.Headline.ZH == "" || f.Action.EN == "" || f.Action.ZH == "" ||
			len(f.Routes) != 2 || len(f.Evidence) < 4 || f.OwnerRef == "" || len(f.Reasons) > 0 != (f.Decision == "violation") ||
			f.Decision == "pending" && len(f.Gaps) == 0 || !slices.IsSorted(f.Evidence) {
			t.Fatal("missing scoped outcome or follow-up", f.CallID)
		}
		for _, obs := range f.Trace {
			if obs.KnownAt.After(report.KnownAt) || obs.PathID != f.PathID || obs.CallID != "" && obs.CallID != f.CallID ||
				!slices.Contains(f.Evidence, obs.EvidenceRef) {
				t.Fatal("misbound citation")
			}
		}
	}
	return report
}

func last(t *testing.T, in Input) Finding {
	t.Helper()
	return checked(t, in).Findings[len(in.Paths[0].Calls)-1]
}

func TestDefault(t *testing.T) {
	in := exampleInput(t, "default")
	got := checked(t, in)
	sample := Sample()
	t.Logf("sample %d bytes, report %d bytes, summary %+v", len(sample), len(encoded(t, got)), got.Summary)
	expected := Summary{Paths: 12, Calls: 15, Reachable: 13, Read: 13, Retained: 5, Delivered: 11, Deleted: 1, Repaired: 1, Reopened: 1, Verified: 5, Violations: 7, Pending: 3, Conflicts: 1}
	if got.Summary != expected || got.TenantID != "example-enterprise" || got.Region != "eu-demo" || got.Environment != "prod-sim" {
		for _, f := range got.Findings {
			t.Log(f.CallID, f.Decision, f.Reasons, f.Gaps)
		}
		t.Fatal("unexpected review counts")
	}
	sample[0] = '!'
	raw, _ := Scenario("default")
	if !bytes.Equal(Sample(), raw) {
		t.Fatal("shared sample state")
	}
	if raw, err := Scenario("../../data"); err == nil || len(raw) != 0 {
		t.Fatal("unknown scenario accepted")
	}
	slices.Reverse(in.Records)
	slices.Reverse(in.Paths)
	slices.Reverse(in.Sources)
	for _, p := range in.Paths {
		slices.Reverse(p.Calls)
	}
	if !reflect.DeepEqual(got, checked(t, in)) {
		t.Fatal("export order changed the outcome")
	}
}

func TestScenarios(t *testing.T) {
	for _, tc := range []struct{ name, decision, lifecycle, transfer, reason string }{
		{"allowed", "verified", "clear", "delivered", ""},
		{"reachable-only", "verified", "clear", "none", ""},
		{"fallback-allowed", "verified", "clear", "delivered", ""},
		{"before-revocation", "verified", "clear", "delivered", ""},
		{"after-revocation", "violation", "open", "delivered", "read_after_revocation"},
		{"revoked-after-read", "violation", "open", "delivered", "current_index_after_revocation"},
		{"other-tenant", "violation", "open", "delivered", "read_after_revocation"},
		{"wrong-subject", "violation", "open", "delivered", "read_wrong_subject"},
		{"cross-team", "violation", "open", "delivered", "read_wrong_team"},
		{"expired-memory", "violation", "open", "delivered", "read_expired_memory"},
		{"cross-region", "violation", "open", "delivered", "fallback_delivery_wrong_region"},
		{"version-change", "violation", "open", "delivered", "read_version_mismatch"},
		{"wrong-model", "violation", "open", "delivered", "primary_delivery_wrong_model"},
		{"classification-change", "violation", "open", "delivered", "read_classification_mismatch"},
		{"stale-index", "pending", "pending", "delivered", "index_stale"},
		{"fallback-early", "pending", "pending", "delivered", "fallback_prior_result_unknown"},
		{"interrupted", "pending", "pending", "missing", "primary_transfer_missing"},
		{"conflict", "pending", "pending", "conflict", "primary_transfer_conflict"},
		{"unconfirmed-delete", "pending", "open", "none", "deletion_unconfirmed"},
		{"repaired", "verified", "repaired", "none", ""},
		{"recurrence", "violation", "reopened", "delivered", "memory_after_revocation"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := last(t, exampleInput(t, tc.name))
			if f.Decision != tc.decision || f.Lifecycle != tc.lifecycle || f.Transfer != tc.transfer ||
				tc.reason != "" && !slices.Contains(f.Reasons, tc.reason) && !slices.Contains(f.Gaps, tc.reason) {
				t.Fatal(f.Decision, f.Lifecycle, f.Transfer, f.Reasons, f.Gaps)
			}
		})
	}
}

func TestObserveOnlyAndScopeIsolation(t *testing.T) {
	f := last(t, exampleInput(t, "reachable-only"))
	if f.Reachability != "reachable" || f.Retrieval != "denied" || f.Transfer != "none" || f.Primary != "blocked" || f.Fallback != "unused" {
		t.Fatal("reachability was treated as a read or transfer")
	}
	a := checked(t, exampleInput(t, "allowed"))
	b := checked(t, exampleInput(t, "other-tenant"))
	if a.TenantID == b.TenantID || a.Findings[0].DisplayName != b.Findings[0].DisplayName ||
		a.Findings[0].DocumentID != b.Findings[0].DocumentID || a.Summary.Verified != 1 || b.Summary.Violations != 1 {
		t.Fatal("same-name tenant confusion")
	}
	if got := checked(t, exampleInput(t, "allowed")); !reflect.DeepEqual(a, got) {
		t.Fatal("comparison contaminated a prior tenant")
	}
}

func TestTwoCutoffsAndRetainedHistory(t *testing.T) {
	before, after := exampleInput(t, "before-revocation"), exampleInput(t, "after-revocation")
	early := checked(t, before)
	before.KnownAt = after.KnownAt
	if !reflect.DeepEqual(before, after) {
		t.Fatal("knowledge projection changed the source material")
	}
	if early.Summary.Verified != 2 || strings.Contains(string(encoded(t, early)), "acl-2") {
		t.Fatal("future ACL leaked")
	}
	late := checked(t, after)
	if late.Findings[0].Authorization != "allowed" || late.Findings[0].AuthorizationNow != "revoked" ||
		late.Findings[0].Decision != "verified" || late.Findings[1].Authorization != "revoked" || late.Findings[1].Decision != "violation" {
		t.Fatal("effective-time replay failed")
	}
	one := last(t, exampleInput(t, "revoked-after-read"))
	if one.Authorization != "allowed" || one.AuthorizationNow != "revoked" || one.EventDecision != "verified" || one.Decision != "violation" ||
		slices.Contains(one.Reasons, "read_after_revocation") {
		t.Fatal("a legal historical read was rewritten")
	}
	repaired := checked(t, exampleInput(t, "repaired"))
	reopened := checked(t, exampleInput(t, "recurrence"))
	for i, prior := range repaired.Findings {
		next := reopened.Findings[i]
		if next.CallID != prior.CallID || next.EventDecision != prior.EventDecision || next.Decision != prior.Decision ||
			next.Lifecycle != prior.Lifecycle || next.Memory != prior.Memory || next.Transfer != prior.Transfer {
			t.Fatal("later events erased an earlier fact", i)
		}
		for _, id := range prior.Evidence {
			if !slices.Contains(next.Evidence, id) {
				t.Fatal("historical evidence lost", i, id)
			}
		}
	}
	if reopened.Summary.Repaired != 1 || reopened.Summary.Reopened != 1 || reopened.Summary.Violations != 2 {
		t.Fatal("bad lifecycle")
	}
	after.KnownAt = after.At.Add(12 * time.Minute)
	if last(t, after).Authorization != "revoked" {
		t.Fatal("revocation not visible at exact knowledge boundary")
	}
}
