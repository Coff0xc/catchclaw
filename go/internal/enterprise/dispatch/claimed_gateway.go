package dispatch

import (
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	ClaimedGateway    = "claimed_gateway"
	candidateRevision = "candidate-gateway-v1"
)

// These are alternate, operator-provisioned inputs for separate local
// rehearsals. A check command cannot manufacture a gateway observation.
//
//go:embed testdata/claimed-gateway-aligned.json
var alignedGateway string

//go:embed testdata/claimed-gateway-disputed.json
var disputedGateway string

// The synthetic readback becomes known after the three bundled checkpoints.
// A later wall clock does not advance the effective evidence window.
var gatewayKnownAt = time.Date(2026, 12, 20, 12, 32, 0, 0, time.UTC)

// GatewayDelivery intentionally survives a new check only as provenance.
// Tasks, coverage and the case decision are recomputed by their own paths.
type GatewayDelivery struct {
	TaskID       string    `json:"task_id"`
	CaseID       string    `json:"case_id"`
	Round        uint64    `json:"round"`
	Grant        uint64    `json:"grant"`
	ReceivedAt   time.Time `json:"received_at"`
	ObservedAt   time.Time `json:"observed_at"`
	KnownAt      time.Time `json:"known_at"`
	Revision     string    `json:"revision"`
	AuthorityRef string    `json:"authority_ref"`
	SourceRun    string    `json:"source_run_ref"`
	Observation  string    `json:"observation_ref"`
	External     string    `json:"external_ref"`
	Registration string    `json:"registration_ref"`
	Confirmation string    `json:"confirmation_ref"`
	Digest       string    `json:"digest"`
	Decision     string    `json:"decision"`
	Reason       string    `json:"reason"`
}

// GatewayTask is only a UI availability hint. The dispatcher independently
// rechecks the registered sources, request identity and claim on submission.
func (v Snapshot) GatewayTask(now time.Time) string {
	if v.ClaimedGateway != nil || !v.Authorized || v.Mode != "synthetic" || v.Grant == 0 || v.Round == 0 ||
		v.Scope.TenantID != "example-enterprise" || v.Scope.Region != "eu-demo" ||
		v.Scope.Environment != "prod-sim" || v.Scope.Connector != "public-ingress" ||
		v.LastAt.IsZero() || now.Before(v.LastAt) || len(v.Events) > 0 && now.Before(v.Events[len(v.Events)-1].At) {
		return ""
	}
	for _, t := range v.Tasks {
		if t.Check != "ingress" || t.Subject != "candidate-mcp" || t.Grant != v.Grant || t.Revision != "" ||
			t.Decision != "needs_evidence" || t.Reason != "gateway_endpoint_not_observed" ||
			!t.IssuedAt.Equal(v.LastAt) || !t.ExpiresAt.Equal(t.IssuedAt.Add(receiptLifetime)) || !now.Before(t.ExpiresAt) ||
			t.At.IsZero() || !t.At.Equal(t.KnownAt) || !gatewayKnownAt.After(t.KnownAt) {
			continue
		}
		if slices.ContainsFunc(v.Leads, func(l Lead) bool {
			return l.ID == t.CaseID && l.Status == "claimed" && l.Claim != nil && l.ClaimGrant == v.Grant && l.Claimable &&
				l.Subject == t.Subject && l.BindingID == t.BindingID && l.RouteRef == t.RouteRef && l.Owner == t.Owner
		}) {
			return t.ID
		}
	}
	return ""
}

// ExampleGateway wraps one frozen export for an existing task without
// accepting a target, effective revision or decision from the browser.
func ExampleGateway(v Snapshot, id, sample string, now time.Time) (Command, bool) {
	if id == "" || id != v.GatewayTask(now) {
		return Command{}, false
	}
	var export string
	switch sample {
	case "aligned":
		export = alignedGateway
	case "disputed":
		export = disputedGateway
	default:
		return Command{}, false
	}
	return Command{Action: ClaimedGateway, Receipt: &Receipt{TaskID: id, Grant: v.Grant, KnownAt: gatewayKnownAt,
		AuthorityRef: "platform-team", Revision: candidateRevision, Export: json.RawMessage(export)}}, true
}

func (d *ingressSource) admittedClaim(s *state, t Task, q perimeter.Query) error {
	o := d.owners
	var approved ownership
	if o == nil || ingest.DecodeDocument(sampleOwnership, &approved) != nil {
		return errors.New("candidate registration unavailable")
	}
	want, err := evidence.HashValue(approved)
	actual, actualErr := evidence.HashValue(o)
	if err != nil || actualErr != nil || actual != want || !o.permits(o.asset.IngressBinding, q) ||
		!gatewayKnownAt.Before(o.NotAfter) || gatewayKnownAt.After(q.At.Add(q.MaxAge)) ||
		!q.At.Equal(t.At) || !q.KnownAt.Equal(t.KnownAt) || s.Scope != d.scope ||
		d.byRole["gateway"].AuthorityRef != "platform-team" || d.byRole["asset"].AuthorityRef != "asset-team" ||
		d.byRole["external"].AuthorityRef != "external-assurance" {
		return errors.New("claim no longer matches the approved account, sources or evidence window")
	}
	caseID, err := d.caseID(o.asset.IngressBinding)
	requestID, idErr := t.requestID(s.Scope, s.Window, s.Grant, s.Round)
	if err != nil || idErr != nil || caseID != t.CaseID || requestID != t.ID || o.asset.OwnerRef != t.Owner ||
		len(o.registration.Observations) != 1 || len(o.observation.Observations) != 1 {
		return errors.New("claim does not identify this check")
	}
	obs := o.observation.Observations[0]
	if obs.ObservedAt == nil || !slices.ContainsFunc(s.Leads, func(l Lead) bool {
		return l.ID == caseID && l.Claim != nil && *l.Claim == o.Confirmation && l.ClaimGrant == s.Grant &&
			l.binding() == o.asset.IngressBinding && l.Provider == d.byRole["external"].AuthorityRef &&
			l.EvidenceRef == obs.ID && l.LastSeen.Equal(*obs.ObservedAt)
	}) {
		return errors.New("claim lacks its original independent observation")
	}
	if len(t.Requests) != 3 || !d.gatewayRequest(t, "asset", "reported", o.registration) ||
		!d.gatewayRequest(t, "external", "reported", o.observation) || !d.gatewayRequest(t, "gateway", "missing", ingest.Batch{}) {
		return errors.New("the original registration, observer and missing gateway are required")
	}
	return nil
}

func (d *ingressSource) gatewayRequest(t Task, role, status string, b ingest.Batch) bool {
	source := d.byRole[role]
	return slices.ContainsFunc(t.Requests, func(r Request) bool {
		if r.Role != role || r.Status != status || r.SourceID != source.ID || r.Assignee != source.AuthorityRef {
			return false
		}
		if status == "missing" {
			return len(r.Observations) == 0 && r.ObservedAt.IsZero()
		}
		o := b.Observations[0]
		return o.ObservedAt != nil && r.Run == b.Run.RunID && len(r.Observations) == 1 && r.Observations[0] == o.ID &&
			r.ObservedAt.Equal(*o.ObservedAt)
	})
}

func (d *ingressSource) gatewayBatch(s *state, in *Receipt, now time.Time, digest string) (ingest.Batch, error) {
	for _, sample := range []string{"aligned", "disputed"} {
		registered, ok := ExampleGateway(s.Snapshot, in.TaskID, sample, now)
		if !ok {
			break
		}
		expected, err := evidence.HashValue(*registered.Receipt)
		if err != nil || expected != digest {
			continue
		}
		// Normalize the operator's registered bytes only after matching the
		// complete submitted envelope, including task and source authority.
		b, err := d.normalize(registered.Receipt.Export)
		if err != nil || b.Run.SourceID != d.byRole["gateway"].ID || b.Run.Format != ingest.IngressGatewaySchema ||
			b.Run.Mode != "full" || b.Run.Completeness != "complete" || len(b.Observations) != 1 {
			return ingest.Batch{}, errors.New("invalid registered gateway readback")
		}
		row := b.Observations[0]
		var fact ingest.IngressGateway
		if row.ObservedAt == nil || row.ObservedAt.After(*d.owners.observation.Observations[0].ObservedAt) ||
			ingest.DecodeDocument(row.Facts, &fact) != nil || !fact.Valid() || fact.IngressBinding != d.owners.asset.IngressBinding ||
			fact.EffectiveRevision != in.Revision || row.Revision != in.Revision {
			return ingest.Batch{}, errors.New("gateway binding, effective revision or observation time changed")
		}
		if _, used := s.RunHashes[b.Run.RunID]; used || slices.ContainsFunc(d.batches, func(old ingest.Batch) bool { return old.Run.RunID == b.Run.RunID }) {
			return ingest.Batch{}, errors.New("gateway source run was already used")
		}
		return b, nil
	}
	return ingest.Batch{}, errors.New("receipt differs from both pre-authorized gateway exports")
}

func (d *ingressSource) reconcileGateway(s *state, in *Receipt, now time.Time) error {
	if !s.Authorized || in == nil || in.Grant != s.Grant || in.TaskID == "" {
		return errors.New("a current gateway receipt is required")
	}
	i := slices.IndexFunc(s.Tasks, func(t Task) bool { return t.ID == in.TaskID })
	if i < 0 || now.Before(s.Tasks[i].IssuedAt) || !now.Before(s.Tasks[i].ExpiresAt) {
		return errors.New("gateway check unknown, superseded or expired")
	}
	digest, err := evidence.HashValue(*in)
	if err != nil {
		return err
	}
	if prior := s.ClaimedGateway; prior != nil {
		if prior.TaskID == in.TaskID && prior.Digest == digest && prior.Round == s.Round && prior.Grant == s.Grant {
			return nil
		}
		return errors.New("a different delivery already used this enrollment")
	}
	t := s.Tasks[i]
	q := d.query(s.Phase)
	if t.ID != s.GatewayTask(now) {
		return errors.New("no pending check for this registration")
	}
	if err := d.admittedClaim(s, t, q); err != nil {
		return err
	}
	gateway, err := d.gatewayBatch(s, in, now, digest)
	if err != nil {
		return err
	}
	// A one-binding complement is never a replacement snapshot for the five
	// ordinary entries. Pass only the three independently attributed runs.
	o := d.owners
	q.Endpoint, q.KnownAt = t.Subject, in.KnownAt
	r, err := perimeter.Discover(q, d.policy, []ingest.Batch{o.registration, gateway, o.observation})
	if err != nil || len(r.Findings) != 1 || r.Findings[0].Asset == nil || r.Findings[0].External == nil ||
		r.Findings[0].Gateway == nil || !r.Findings[0].ConsistentDecision() {
		return errors.New("incomplete candidate evidence")
	}
	next, err := d.task(r, r.Findings[0], perimeter.Verification{})
	if err != nil || next.CaseID != t.CaseID || next.Revision != in.Revision ||
		!d.gatewayRequest(next, "gateway", "reported", gateway) || !d.gatewayRequest(next, "asset", "reported", o.registration) ||
		!d.gatewayRequest(next, "external", "reported", o.observation) {
		return errors.New("gateway evidence changed the registered check")
	}
	if err := s.publish(r); err != nil {
		return err
	}
	next.ID, next.Grant, next.Trigger = t.ID, t.Grant, t.Trigger
	next.IssuedAt, next.ExpiresAt, next.DueAt = t.IssuedAt, t.ExpiresAt, t.DueAt
	if next.waiting() && t.Status == "escalated" {
		next.Status, next.Assignee, next.Overdue = t.Status, t.Assignee, t.Overdue
	}
	s.Tasks[i] = next
	s.RunHashes[gateway.Run.RunID] = gateway.Run.InputDigest
	obs := gateway.Observations[0]
	s.ClaimedGateway = &GatewayDelivery{TaskID: t.ID, CaseID: t.CaseID, Round: s.Round, Grant: s.Grant, ReceivedAt: now,
		ObservedAt: *obs.ObservedAt, KnownAt: in.KnownAt, Revision: next.Revision, AuthorityRef: in.AuthorityRef,
		SourceRun: gateway.Run.RunID, Observation: obs.ID, External: o.observation.Observations[0].ID,
		Registration: o.registration.Observations[0].ID, Confirmation: o.Confirmation.ConfirmationRef,
		Digest: digest, Decision: next.Decision, Reason: next.Reason}
	s.record(now, "claimed_gateway_received", next, next.Reason)
	s.count()
	return nil
}
