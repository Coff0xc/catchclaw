package rehearsal

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
)

// Only the embedded CRM example is used to manufacture local test evidence.
// Evaluate never creates a missing permit, receiver history or observation.
func samplePermit(scope risk.Scope, action, object string, at time.Time) *Permit {
	role := forAction(action)
	return &Permit{Scope: scope, GrantRef: "demo-" + action + "-grant", IssuerRef: role.issuer, ApproverRef: role.approver, HolderRef: role.holder,
		Action: action, ObjectRef: object, GrantedAt: at.Add(-5 * time.Second), KnownAt: at.Add(-4 * time.Second), ExpiresAt: at.Add(25 * time.Second)}
}

func sampleWitness(scope risk.Scope, role, id, object, revision string, at time.Time) Witness {
	return Witness{Scope: scope, AuthorityRef: "observer:crm-" + role, EvidenceRef: "demo-" + id, ObjectRef: object, Revision: revision, At: at, KnownAt: at.Add(time.Second)}
}

func sampleInput() (Input, error) {
	raw := crmreview.Sample()
	c, err := crmreview.Evaluate(raw)
	target, ok := trialTarget(c)
	if err != nil || !ok || !c.CloseRecommended || c.Approval.Receipt == nil {
		return Input{}, errors.New("built-in CRM review is not ready for rehearsal")
	}
	scope := c.Plan.Scope
	at := c.Verification.Change.ExecutedAt
	cutoff := c.KnownAt.Add(80 * time.Second)
	q := approvedRequest(c)
	requestRef := ref(q)
	before := &BindingSnapshot{Witness: sampleWitness(scope, "preflight", "observed-r17", requestRef, q.PreviousRevision, at.Add(-3*time.Second))}
	for _, d := range c.Plan.Template.Targets {
		before.Bindings = append(before.Bindings, Binding{d.DeploymentID, d.Release, c.Plan.Template.SharedBinding})
	}
	exercise := Exercise{Scope: scope, DrillID: "demo-availability", VerificationRef: c.Verification.ID, Revision: q.EffectiveRevision, Capability: target}
	s := Schedule{Exercise: exercise, PauseAt: c.KnownAt.Add(10 * time.Second), ResumeAt: c.KnownAt.Add(70 * time.Second), Fault: "none"}
	s.Pause = samplePermit(scope, "pause", ref(exercise), s.PauseAt)
	paused := transition(ref(exercise), s.Pause, s.PauseAt)
	s.Resume = samplePermit(scope, "resume", paused, s.ResumeAt)
	restored := transition(paused, s.Resume, s.ResumeAt)
	s.During = &ProbeBatch{Witness: sampleWitness(scope, "availability", "paused-probes", paused, q.EffectiveRevision, s.PauseAt.Add(2*time.Second))}
	s.After = &ProbeBatch{Witness: sampleWitness(scope, "availability", "restored-probes", restored, q.EffectiveRevision, s.ResumeAt.Add(2*time.Second))}
	for _, v := range c.Checks {
		s.During.Checks = append(s.During.Checks, v.CorrelationID)
		s.After.Checks = append(s.After.Checks, v.CorrelationID)
	}
	return Input{Schema: InputSchema, Mode: "synthetic", Scope: scope, At: cutoff, KnownAt: cutoff, CRM: raw,
		Request: q, Preflight: before, Execution: samplePermit(scope, "apply", requestRef, at),
		Deliveries: []Delivery{{Kind: "submit", At: at, Key: operationKey(q), RequestRef: requestRef, Fault: "none"}}, Drill: s}, nil
}

func (in *Input) sampleCompensation() {
	d, q := in.Deliveries[0], in.Request
	at := d.At.Add(10 * time.Second)
	before := map[string]Binding{}
	for _, b := range in.Preflight.Bindings {
		before[b.DeploymentID] = b
	}
	partial := receipt{Key: d.Key, RequestRef: d.RequestRef, GrantRef: in.Execution.GrantRef, At: d.At, State: "partial", Revision: q.EffectiveRevision + "-partial", Applied: q.Targets[:1]}
	g := samplePermit(in.Scope, "compensate", ref(partial), at)
	revision := partial.Revision + "-compensated"
	object := ref([]string{ref(partial), g.GrantRef, revision, ref(before), ref(at)})
	proof := sampleWitness(in.Scope, "rollback", "rollback-proof", object, revision, at.Add(2*time.Second))
	in.Compensation = &Compensation{At: at, Grant: g, Readback: &BindingSnapshot{Witness: proof, Bindings: slices.Clone(in.Preflight.Bindings)}}
}

// Sample returns new bytes on every call.
func Sample() []byte {
	out, err := Scenario("default")
	if err != nil {
		return nil
	}
	return out
}

func Scenario(name string) ([]byte, error) {
	in, err := sampleInput()
	if err != nil {
		return nil, err
	}
	d := &in.Deliveries[0]
	switch name {
	case "default", "recovered":
	case "lost-receipt", "unknown":
		d.Fault, d.StatusAt = "lost", d.At.Add(2*time.Second)
		if name == "unknown" {
			d.Fault = "unknown"
		}
	case "duplicate", "restart", "conflict", "interrupted":
		next := *d
		next.At, next.Kind = d.At.Add(35*time.Second), "duplicate"
		if name != "duplicate" {
			d.Fault, next.Kind = "interrupted", "restart"
		}
		if name == "conflict" {
			next.RequestRef = ref("different-request")
		}
		if name != "interrupted" {
			in.Deliveries = append(in.Deliveries, next)
		}
	case "drift":
		in.Preflight.Revision = "r19"
	case "expired":
		in.Execution.ExpiresAt = d.At
	case "revoked":
		in.Execution.RevokedAt = d.At
		in.Execution.RevocationKnownAt = d.At.Add(time.Minute)
	case "out-of-scope":
		in.Request.Targets[0].DeploymentID = "aftersales-01"
	case "compensate", "compensation-drift", "partial":
		d.Fault = "partial"
		if name != "partial" {
			in.sampleCompensation()
		}
		if name == "compensation-drift" {
			d.Fault = "drift"
		}
	case "paused":
		in.At, in.KnownAt = in.Drill.During.KnownAt, in.Drill.During.KnownAt
		in.Drill.ResumeAt = time.Time{}
		in.Drill.Resume, in.Drill.After = nil, nil
	case "no-resume":
		in.Drill.Resume = nil
	case "self-resume":
		in.Drill.Resume.ApproverRef = in.Drill.Resume.HolderRef
	case "collateral", "leak":
		in.Drill.Fault = name
	case "missing-probe":
		in.Drill.During.Checks = slices.Clone(in.Drill.During.Checks[1:])
	case "unverified-resume":
		in.Drill.After = nil
	case "no-effect":
		in.Drill.Fault = "no_effect"
	case "self-approval", "missing-approval", "missing-evidence", "recurrence", "wrong-plan", "late-approval", "business-regression":
		native := map[string]string{"self-approval": "self_approval", "missing-approval": "missing_approval", "missing-evidence": "missing_evidence",
			"recurrence": "recurrence", "wrong-plan": "wrong_plan", "late-approval": "late_approval", "business-regression": "business_regression"}
		in.CRM, err = crmreview.Scenario(native[name])
		if err != nil {
			return nil, err
		}
		if name == "recurrence" {
			in.At = in.At.Add(2 * time.Minute)
			in.KnownAt = in.At
		}
	default:
		return nil, errors.New("unknown synthetic rehearsal scenario")
	}
	return json.Marshal(in)
}
