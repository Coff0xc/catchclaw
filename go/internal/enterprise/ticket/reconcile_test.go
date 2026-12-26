package ticket

import (
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/impact"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

func TestDoneCannotDecideRepairs(t *testing.T) {
	tests := []struct {
		name, state, reason string
		edit                func(*Fact)
	}{
		{"verified", "verified", "independent_review", func(*Fact) {}},
		{"no case", "pending", "case_missing", func(f *Fact) { *f = Fact{} }},
		{"binding", "pending", "binding_changed", func(f *Fact) { f.BindingID = "retired" }},
		{"scope", "pending", "binding_changed", func(f *Fact) { f.Scope.Environment = "other" }},
		{"owner", "pending", "binding_changed", func(f *Fact) { f.OwnerRef = "former" }},
		{"version", "pending", "version_unknown", func(f *Fact) { f.Version = "" }},
		{"no reviewer", "pending", "review_missing", func(f *Fact) { f.Review = nil }},
		{"same issuer", "pending", "review_missing", func(f *Fact) { f.Review.Independent = false }},
		{"pre-change verification", "pending", "review_missing", func(f *Fact) { f.Review.VerifiedAt = f.Review.AppliedAt }},
		{"verified after cutoff", "pending", "review_missing", func(f *Fact) { f.Review.VerifiedAt = at(25) }},
		{"prior approval only", "pending", "review_missing", func(f *Fact) { f.Lifecycle.CloseRecommended = false }},
		{"old change", "pending", "different_change", func(f *Fact) { f.Review.ChangeRef = "different" }},
		{"old effective revision", "pending", "different_change", func(f *Fact) { f.Revision = "runtime-1" }},
		{"old effective version", "pending", "different_change", func(f *Fact) { f.Version = "1.0" }},
		{"different check", "pending", "different_change", func(f *Fact) { f.Review.CheckRef = "wrong-check" }},
		{"conflicting reports", "pending", "case_conflict", func(f *Fact) { f.Lifecycle.Conflict = true }},
		{"later case", "pending", "case_after_cutoff", func(f *Fact) { f.KnownAt = at(43) }},
		{"still affected", "affected", "risk_confirmed", func(f *Fact) { f.Lifecycle.Risk = risk.Confirmed; f.Decision = "affected" }},
		{"prior round", "pending", "different_round", func(f *Fact) { f.Lifecycle.Round++ }},
		{"reopened keeps history", "reopened", "risk_recurred", func(f *Fact) {
			f.Lifecycle.Round++
			f.Lifecycle.Risk = risk.Confirmed
			f.Decision = "reopened"
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			x := example()
			test.edit(&x.fact)
			r := x.report(t)
			d := r.Deployments[0]
			if r.External.State != "done" || d.State != test.state || d.Reason != test.reason || r.Business != nil ||
				(d.State == "verified") == d.VerifiedAt.IsZero() || r.Summary.Verified+r.Summary.Affected+r.Summary.Pending+r.Summary.Reopened != 1 {
				t.Fatal(r)
			}
			x.Readback = nil
			if noTicket := x.report(t); !reflect.DeepEqual(noTicket.Deployments, r.Deployments) || noTicket.External.State != "unconfirmed" {
				t.Fatal("missing ticket readback rewrote independent case evidence")
			}
		})
	}
}

func links() (impact.Link, delegation.Finding) {
	l := impact.Link{At: at(22), DeploymentKey: "deployment", AgentKey: "actor", FindingID: "finding", CallID: "call", TaskID: "task",
		OperationID: "operation", Actor: "agent", Tool: "notify", Target: "account",
		Effect: "completed", ReceiptID: "ledger", Transfer: "delivered", TransferID: "delivery", Destination: "other-team", DataClass: "synthetic"}
	f := delegation.Finding{ID: l.FindingID, At: l.At, TaskID: l.TaskID, CallID: l.CallID, OperationID: l.OperationID, Delegate: l.Actor,
		Permission: delegation.Permission{Tool: l.Tool, Target: l.Target}, Decision: "expected", Effect: l.Effect,
		ReceiptID: l.ReceiptID, Transfer: l.Transfer, ObservedDestination: l.Destination, ObservedDataClass: l.DataClass}
	return l, f
}

func TestOutcomeClaimsAreScopedToExactCalls(t *testing.T) {
	l, f := links()
	for name, edit := range map[string]func(*impact.Link, *delegation.Finding){
		"call":                 func(l *impact.Link, _ *delegation.Finding) { l.CallID = "another" },
		"operation":            func(l *impact.Link, _ *delegation.Finding) { l.OperationID = "another" },
		"actor":                func(l *impact.Link, _ *delegation.Finding) { l.Actor = "another" },
		"receipt":              func(l *impact.Link, _ *delegation.Finding) { l.ReceiptID = "another" },
		"outcome":              func(l *impact.Link, _ *delegation.Finding) { l.Effect = "unsupported" },
		"destination":          func(_ *impact.Link, f *delegation.Finding) { f.ObservedDestination = "another" },
		"delivery":             func(l *impact.Link, _ *delegation.Finding) { l.TransferID = "" },
		"unsupported transfer": func(l *impact.Link, _ *delegation.Finding) { l.Transfer = "unreported" },
		"unrequested":          func(l *impact.Link, _ *delegation.Finding) { l.Transfer = "not_requested" },
		"late":                 func(l *impact.Link, _ *delegation.Finding) { l.At = l.At.Add(time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			a, b := l, f
			edit(&a, &b)
			if _, ok := outcome(a, b); ok {
				t.Fatal("accepted another operation")
			}
		})
	}
	x := example()
	x.fact.Links = []impact.Link{l, l}
	x.fact.Findings = []delegation.Finding{f}
	r := x.report(t)
	if r.Business == nil || *r.Business != (Business{Calls: 1, Effects: 1, Delivered: 1}) || len(r.Deployments[0].Calls) != 1 {
		t.Fatal("counted the same operation twice", r.Business)
	}
	x.fact.Findings[0].Decision = "confirmed_risk"
	if x.report(t).Business.Abnormal != 1 {
		t.Fatal("lost independent adverse finding")
	}
	x.fact.Findings = append(x.fact.Findings, f)
	if x.report(t).Business != nil {
		t.Fatal("ambiguous finding linked")
	}
	x.fact.Findings = []delegation.Finding{f}
	l.Effect, l.Transfer = "unconfirmed", "unconfirmed"
	x.fact.Links = []impact.Link{l}
	if got := x.report(t); got.Business.Pending != 1 || got.Business.Effects != 0 || got.Business.Delivered != 0 || got.Deployments[0].Calls[0].ReceiptID != "" {
		t.Fatal("restored unverified outcome from original finding")
	}
	l.Effect = "completed"
	x.fact.Links = []impact.Link{l}
	if got := x.report(t); got.Business.Pending != 1 || got.Business.Effects != 1 || got.Business.Delivered != 0 {
		t.Fatal("transfer inferred from effect")
	}
	l.Transfer, f.Transfer = "not_requested", "not_requested"
	if _, ok := outcome(l, f); !ok {
		t.Fatal("lost a local-only effect")
	}
	x.fact.Lifecycle.Round++
	if x.report(t).Business != nil {
		t.Fatal("used previous round's mapping")
	}
	x.fact.Lifecycle.Round--
	x.fact.Lifecycle.Conflict = true
	if x.report(t).Business != nil {
		t.Fatal("linked contradictory original reports")
	}
}

func TestOutcomeIdentityCutoffAndPendingAreIndependent(t *testing.T) {
	x := example()
	l, f := links()
	l.Effect, l.Transfer = "unconfirmed", "unconfirmed"
	f.Decision = "confirmed_risk"
	x.fact.Links = []impact.Link{l}
	x.fact.Findings = []delegation.Finding{f}
	r := x.report(t)
	if r.Business == nil || *r.Business != (Business{Calls: 1, Abnormal: 1, Pending: 1}) ||
		r.Deployments[0].Calls[0].Decision != f.Decision || !r.Deployments[0].Calls[0].PendingEvidence {
		t.Fatal("missing receipt masked a confirmed delegation risk", r)
	}
	other := l
	other.AgentKey = "other-agent"
	x.fact.Links = append(x.fact.Links, other)
	r = x.report(t)
	calls := r.Deployments[0].Calls
	if r.Business.Calls != 2 || len(calls) != 2 || calls[0].OperationRef == "" || calls[0].OperationRef == calls[1].OperationRef {
		t.Fatal("finding alone collapsed independent calls", r)
	}
	l.At = x.At.Add(time.Second)
	x.fact.Links = []impact.Link{l}
	x.fact.Findings[0].At = l.At
	if x.report(t).Business != nil {
		t.Fatal("accepted a call after the event cutoff")
	}
}

func TestConflictingResultsCannotPublishPartialTotals(t *testing.T) {
	x := example()
	l, f := links()
	x.fact.Links = []impact.Link{l}
	x.fact.Findings = []delegation.Finding{f}
	other := x.Plan.Targets[0]
	other.CaseID = "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"
	x.policy.Plan.Targets = append(x.policy.Plan.Targets, other)
	x.Plan = x.policy.Plan
	b := x.policy.binding()
	x.Permit.Binding, x.History.Binding, x.Readback.Binding = b, b, b
	for i := range x.Deliveries {
		x.Deliveries[i].Event.Data.Binding = b
	}
	raw := encode(t, x.Input)
	got, err := Reconcile(raw, []Policy{x.policy}, func(target Target, _, _ time.Time) (Fact, error) {
		fact := x.fact
		fact.CaseID = target.CaseID
		if target == other {
			changed := l
			changed.TransferID = "different-receipt"
			fact.Links = []impact.Link{changed}
		}
		return fact, nil
	})
	if err == nil || errors.Is(err, ErrScope) || got.Business != nil || len(got.Deployments) != 0 {
		t.Fatal("partial comparison leaked", got, err)
	}
}
