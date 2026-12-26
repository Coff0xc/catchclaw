package ticket

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type fixture struct {
	Input
	policy Policy
	fact   Fact
}

func at(minute int) time.Time { return time.Date(2026, 12, 20, 12, minute, 0, 0, time.UTC) }

func example() fixture {
	target := Target{CaseID: strings.TrimPrefix(evidence.HashBytes([]byte("approved-case")), evidence.HashPrefix),
		Kind: "supply", Connector: "registry", DeploymentID: "mcp-one", BindingID: "mcp-incarnation", Round: 1, OwnerRef: "service-owner",
		ChangeRef: "upgrade-one", Revision: "runtime-2", Version: "2.0", CheckRef: "business-2"}
	p := Policy{Scope: catalog.Scope{TenantID: "example", Region: "eu", Environment: "synthetic"},
		Issue:     Issue{SiteRef: "site-1", ProjectID: "1234", IssueID: "4455"},
		Window:    catalog.Window{ValidFrom: at(0), KnownAt: at(0), ValidUntil: at(60)},
		Plan:      Plan{ID: "demo-plan", Revision: 1, Targets: []Target{target}},
		PermitRef: "read-one", GrantAuthority: "owner-office", ReaderRef: "ticket-reader", EventSource: "urn:catchclaw:synthetic:ticket:site-1"}
	plan := p.Plan
	plan.Targets = slices.Clone(p.Plan.Targets)
	b := p.binding()
	observation := func(id string) Observation {
		return Observation{Binding: b, ReaderRef: p.ReaderRef, EvidenceRef: id, At: at(30), KnownAt: at(31)}
	}
	in := Input{Schema: InputSchema, Mode: "synthetic", Scope: p.Scope, At: at(35), KnownAt: at(42), Plan: plan,
		Permit:   Permit{Binding: b, Window: p.Window, AuthorityRef: p.GrantAuthority, EvidenceRef: p.PermitRef},
		History:  &History{Observation: observation("history-export")},
		Readback: &Readback{Observation: observation("independent-reader"), ChangeID: "change-a", UpdatedAt: at(27), StatusID: doneID, Resolution: fixedID}}
	for i, row := range []Change{
		{Transition: Transition{ID: "change-z", From: openID, To: activeID}, At: at(7)},
		{Transition: Transition{ID: "change-a", From: activeID, To: doneID, Resolution: fixedID}, At: at(27)},
	} {
		e := Event{SpecVersion: "1.0", ID: "delivery-" + row.ID, Source: p.EventSource, Type: eventType, Subject: "issue/4455",
			Time: row.At, ContentType: "application/json", Data: Data{Binding: b, Transition: row.Transition}}
		in.Deliveries = append(in.Deliveries, Delivery{ReceivedAt: row.At.Add(time.Minute), Event: e})
		in.History.Pages = append(in.History.Pages, Page{Start: i, Total: 2, Last: i == 1, Changes: []Change{row}})
	}
	f := Fact{Scope: p.Scope, CaseID: target.CaseID, Kind: target.Kind, Connector: target.Connector, DeploymentID: target.DeploymentID,
		BindingID: target.BindingID, OwnerRef: target.OwnerRef, CaseDigest: evidence.HashBytes([]byte("original-v2")),
		Version: "2.0", Revision: "runtime-2", Decision: "ready_to_close", At: at(23), KnownAt: at(24),
		Lifecycle: risk.Projection{Round: 1, Risk: risk.Clear, State: risk.StatePending, CloseRecommended: true},
		Review: &Review{ChangeRef: target.ChangeRef, CheckRef: target.CheckRef, Version: target.Version, Revision: target.Revision,
			AppliedAt: at(12), VerifiedAt: at(21), Independent: true}}
	return fixture{in, p, f}
}

func encode(t *testing.T, v any) []byte {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (x fixture) report(t *testing.T) Report {
	t.Helper()
	lookups := 0
	r, err := Reconcile(encode(t, x.Input), []Policy{x.policy}, func(target Target, a, k time.Time) (Fact, error) {
		if target != x.policy.Plan.Targets[0] || !a.Equal(x.At) || !k.Equal(x.KnownAt) {
			t.Fatal("untrusted lookup")
		}
		lookups++
		return x.fact, nil
	})
	if err != nil || r.Schema != ReportSchema || r.External.Next.ZH == "" || r.External.Next.EN == "" ||
		r.Summary.Bindings != len(r.Deployments) || lookups != r.Summary.Bindings {
		t.Fatal("invalid projection", err, r)
	}
	if r.External.State == "blocked" {
		if lookups != 0 || r.Binding != nil || r.Business != nil {
			t.Fatal("blocked request disclosed workspace data")
		}
	} else if lookups != 1 || r.Deployments[0].Next.ZH == "" || r.Deployments[0].Next.EN == "" {
		t.Fatal("incomplete deployment comparison")
	}
	return r
}

func TestConfirmationWaitsForTheLastRequiredSource(t *testing.T) {
	x := example()
	x.History.KnownAt = at(36)
	if got := x.report(t).External; !got.HistoryKnownAt.Equal(at(36)) || !got.ConfirmedAt.Equal(at(36)) || !got.KnownAt.Equal(at(31)) {
		t.Fatalf("premature confirmation before history was known: %+v", got)
	}
	x.Deliveries[1].ReceivedAt = at(39)
	if got := x.report(t).External; !got.ConfirmedAt.Equal(at(39)) || !got.EffectiveAt.Equal(at(27)) {
		t.Fatalf("late delivery changed the effective clock: %+v", got)
	}
	x.KnownAt = at(38)
	if got := x.report(t).External; !got.ConfirmedAt.IsZero() || got.State != "unconfirmed" {
		t.Fatalf("future notification leaked into confirmation: %+v", got)
	}
}

func TestTwoClocksAndReplays(t *testing.T) {
	x := example()
	r := x.report(t)
	if r.External.State != "done" || r.External.Changes != 2 || r.External.Notices != 2 || r.External.Duplicates != 0 ||
		!r.External.ReceivedAt.Equal(at(28)) || !r.External.EffectiveAt.Equal(at(27)) || !r.External.ReadAt.Equal(at(30)) ||
		!r.External.KnownAt.Equal(at(31)) || r.Summary.Verified != 1 || r.Business != nil {
		t.Fatal("incorrect clocks or invented business evidence", r)
	}
	retry := x.Deliveries[1]
	retry.ReceivedAt = at(40)
	x.Deliveries = append(x.Deliveries, retry)
	retry.Event.ID = "secondary-delivery"
	x.Deliveries = append(x.Deliveries, retry)
	x.Deliveries[0].ReceivedAt = at(41)
	slices.Reverse(x.Deliveries)
	slices.Reverse(x.History.Pages)
	repeated := x.report(t)
	r.External.Duplicates = 2
	if !reflect.DeepEqual(repeated, r) {
		t.Fatal("late prior notice or retries changed the result", repeated)
	}
	// Contradictions which had not arrived yet must not poison an earlier cut.
	retry.Event.Data.To = reopenedID
	retry.ReceivedAt = at(43)
	x.Deliveries = append(x.Deliveries, retry)
	if !reflect.DeepEqual(x.report(t), r) {
		t.Fatal("future evidence leaked into history")
	}
	x.KnownAt = at(43)
	if got := x.report(t); got.External.State != "conflict" || got.Summary.Verified != 1 {
		t.Fatal("visible conflict ignored or case changed", got)
	}
}

func TestIncompleteAndContradictoryHistory(t *testing.T) {
	tests := []struct {
		name, state, reason string
		change              func(*fixture)
	}{
		{"no-history", "unconfirmed", "history_incomplete", func(x *fixture) { x.History = nil }},
		{"first page absent", "unconfirmed", "history_incomplete", func(x *fixture) { x.History.Pages = x.History.Pages[1:] }},
		{"last page absent", "unconfirmed", "history_incomplete", func(x *fixture) { x.History.Pages = x.History.Pages[:1] }},
		{"overlap", "unconfirmed", "history_incomplete", func(x *fixture) { x.History.Pages[1].Start = 0 }},
		{"empty page", "unconfirmed", "history_incomplete", func(x *fixture) { x.History.Pages[1].Changes = []Change{} }},
		{"flipped last indicator", "unconfirmed", "history_incomplete", func(x *fixture) { x.History.Pages[0].Last = true }},
		{"different totals", "unconfirmed", "history_incomplete", func(x *fixture) { x.History.Pages[1].Total++ }},
		{"late history", "unconfirmed", "history_incomplete", func(x *fixture) { x.History.KnownAt = at(43) }},
		{"missing readback", "unconfirmed", "readback_missing", func(x *fixture) { x.Readback = nil }},
		{"late readback", "unconfirmed", "readback_missing", func(x *fixture) { x.Readback.KnownAt = at(43) }},
		{"different checkpoints", "unconfirmed", "readback_stale", func(x *fixture) { x.Readback.At = at(29) }},
		{"stale snapshot", "unconfirmed", "readback_stale", func(x *fixture) { x.At, x.KnownAt = at(46), at(48) }},
		{"stale status", "conflict", "readback_conflict", func(x *fixture) { x.Readback.StatusID = activeID }},
		{"same status old revision", "conflict", "readback_conflict", func(x *fixture) { x.Readback.ChangeID = "previous-done" }},
		{"leftover resolution", "conflict", "readback_conflict", func(x *fixture) { x.Readback.Resolution = "" }},
		{"unknown workflow", "unconfirmed", "workflow_unknown", func(x *fixture) { x.History.Pages[1].Changes[0].Resolution = "not-fixed" }},
		{"missing delivery", "unconfirmed", "delivery_missing", func(x *fixture) { x.Deliveries = x.Deliveries[:1] }},
		{"delivery outside cut", "unconfirmed", "delivery_missing", func(x *fixture) { x.Deliveries[1].ReceivedAt = at(43) }},
		{"delivery not in export", "unconfirmed", "history_incomplete", func(x *fixture) { x.Deliveries[1].Event.Data.ID = "change-not-visible" }},
		{"notification contradicts history", "conflict", "delivery_conflict", func(x *fixture) { x.Deliveries[1].Event.Data.From = reopenedID }},
		{"one id different fact", "conflict", "delivery_conflict", func(x *fixture) { x.Deliveries[1].Event.ID = x.Deliveries[0].Event.ID }},
		{"one change conflicting times", "conflict", "delivery_conflict", func(x *fixture) {
			d := x.Deliveries[1]
			d.Event.ID = "another-event"
			d.Event.Time = at(26)
			x.Deliveries = append(x.Deliveries, d)
		}},
		{"one source record", "conflict", "source_reused", func(x *fixture) { x.Readback.EvidenceRef = x.History.EvidenceRef }},
		{"receipt used as readback", "conflict", "source_reused", func(x *fixture) { x.Readback.EvidenceRef = x.Deliveries[1].Event.ID }},
		{"late retry reused as readback", "conflict", "source_reused", func(x *fixture) {
			d := x.Deliveries[1]
			d.Event.ID = x.Readback.EvidenceRef
			d.ReceivedAt = at(39)
			x.Deliveries = append(x.Deliveries, d)
		}},
		{"same time conflicting transitions", "conflict", "history_conflict", func(x *fixture) { x.History.Pages[1].Changes[0].At = at(7) }},
		{"identity collision", "conflict", "history_conflict", func(x *fixture) { x.History.Pages[1].Changes[0].ID = "change-z" }},
		{"missing transition", "conflict", "history_conflict", func(x *fixture) { x.History.Pages[1].Changes[0].From = reopenedID }},
		{"history before permission", "unconfirmed", "history_outside_grant", func(x *fixture) { x.History.Pages[0].Changes[0].At = at(-1) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			x := example()
			test.change(&x)
			r := x.report(t)
			if r.External.State != test.state || r.External.Reason != test.reason || r.Summary.Verified != 1 || r.Business != nil {
				t.Fatal("ticket fact leaked into repair classification", r)
			}
		})
	}
}

func TestWorkflowRequiresMatchingStatusAndResolution(t *testing.T) {
	for _, tc := range []struct{ from, to, resolution, want string }{
		{openID, activeID, "", "in_progress"},
		{activeID, doneID, fixedID, "done"},
		{doneID, reopenedID, "", "reopened"},
		{doneID, reopenedID, fixedID, ""},
		{reopenedID, activeID, "", "in_progress"},
		{reopenedID, doneID, fixedID, "done"},
		{activeID, activeID, "", ""},
		{openID, doneID, "", ""},
		{doneID, activeID, "", ""},
		{activeID, reopenedID, "", ""},
		{activeID, "Done", fixedID, ""},
	} {
		if got := workflow(Transition{From: tc.from, To: tc.to, Resolution: tc.resolution}); got != tc.want {
			t.Fatal(tc, got)
		}
	}
}
