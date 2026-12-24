package dispatch

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Cutoffs describe the synthetic evidence clock. Trigger times and deadlines
// use the caller's separate wall clock. Replaying a fixture never makes it new.
type Cutoffs struct {
	Discovery time.Time `json:"discovery"`
	Repair    time.Time `json:"repair"`
	Follow    time.Time `json:"follow"`
	MaxAgeMS  int64     `json:"max_age_ms"`
}

// Material is the offline operator configuration, never a request payload.
type Material struct {
	Policy    json.RawMessage    `json:"policy"`
	Exports   []json.RawMessage  `json:"exports"`
	Changes   []perimeter.Change `json:"changes"`
	Cutoffs   *Cutoffs           `json:"cutoffs,omitempty"`
	Ownership json.RawMessage    `json:"ownership,omitempty"`
}

type ingressSource struct {
	scope    Scope
	policy   ingest.Policy
	byRole   map[string]ingest.Source
	batches  []ingest.Batch
	changes  map[string]perimeter.Change
	preview  Preview
	times    Cutoffs
	identity string
	owners   *ownership
}

func newIngressSource(raw []byte) (*ingressSource, error) {
	var m Material
	if err := ingest.DecodeDocument(raw, &m); err != nil {
		return nil, fmt.Errorf("dispatch material: %w", err)
	}
	p, err := ingest.ParsePolicy(m.Policy)
	if err != nil || p.DataClass != "synthetic" || p.Purpose != "risk_assessment" {
		return nil, errors.New("dispatch requires a synthetic risk assessment policy")
	}
	src := &ingressSource{
		scope:  Scope{TenantID: p.TenantID, Region: p.Region, Scope: p.Sources[0].Scope},
		policy: p, byRole: map[string]ingest.Source{}, changes: map[string]perimeter.Change{},
	}
	if err := src.registerSources(); err != nil {
		return nil, err
	}
	if m.Cutoffs == nil {
		at := time.Date(2026, 12, 20, 12, 1, 0, 0, time.UTC)
		m.Cutoffs = &Cutoffs{Discovery: at, Repair: at.Add(20 * time.Minute), Follow: at.Add(30 * time.Minute), MaxAgeMS: (24 * time.Hour).Milliseconds()}
	}
	src.times = *m.Cutoffs
	if src.times.Discovery.IsZero() || !src.times.Discovery.Before(src.times.Repair) || !src.times.Repair.Before(src.times.Follow) ||
		src.times.MaxAgeMS <= 0 || src.times.MaxAgeMS > int64((1<<63-1)/time.Millisecond) {
		return nil, errors.New("ordered dispatch cutoffs and a positive evidence lifetime are required")
	}
	runs := map[string]string{}
	for i, data := range m.Exports {
		b, err := src.normalize(data)
		if err != nil {
			return nil, fmt.Errorf("dispatch export %d: %w", i+1, err)
		}
		if prev, found := runs[b.Run.RunID]; found {
			if prev != b.Run.InputDigest {
				return nil, errors.New("distinct evidence for one source run")
			}
			continue
		}
		runs[b.Run.RunID] = b.Run.InputDigest
		src.batches = append(src.batches, b)
	}
	for _, c := range m.Changes {
		if c.Schema != perimeter.IngressChangeSchema || !c.Valid() || c.TenantID != p.TenantID || c.Region != p.Region || c.Scope != src.scope.Scope ||
			!ingest.EvidenceReference(c.ExpectedRevision) || !ingest.EvidenceReference(c.ChangeRef) ||
			!src.times.Discovery.Before(c.AppliedAt) || !c.AppliedAt.Before(src.times.Repair) {
			return nil, errors.New("invalid scoped change or effective time")
		}
		if _, dup := src.changes[c.EndpointID]; dup {
			return nil, errors.New("duplicate change target")
		}
		src.changes[c.EndpointID] = c
	}
	if err := src.prepareLeads(m.Ownership); err != nil {
		return nil, err
	}
	if err := src.plan(); err != nil {
		return nil, err
	}
	src.identity, err = evidence.HashValue(struct {
		Input     Material
		Ownership *ownership
	}{m, src.owners})
	return src, err
}

func (d *ingressSource) registerSources() error {
	roles := map[string]string{ingest.IngressAssetsSchema: "asset", ingest.IngressGatewaySchema: "gateway", ingest.IngressObserverSchema: "external", ingest.IngressCanarySchema: "business"}
	authorities := map[string]bool{}
	for _, s := range d.policy.Sources {
		role := roles[s.Schema]
		key := strings.ToLower(s.AuthorityRef)
		if role == "" || d.byRole[role].ID != "" || s.Scope != d.scope.Scope || !ingest.EvidenceReference(s.AuthorityRef) || authorities[key] {
			return errors.New("dispatch sources require distinct authorities, unique roles and one scope")
		}
		if _, err := d.policy.Authorize(s.ID, d.scope.Region); err != nil {
			return err
		}
		authorities[key] = true
		d.byRole[role] = s
	}
	if d.byRole["asset"].ID == "" {
		return errors.New("dispatch needs a registered asset directory")
	}
	return nil
}

func (d *ingressSource) normalize(raw []byte) (ingest.Batch, error) {
	var h struct {
		Source string `json:"source_id"`
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		return ingest.Batch{}, err
	}
	route, err := d.policy.Authorize(h.Source, d.policy.Region)
	if err != nil {
		return ingest.Batch{}, err
	}
	b, err := ingest.Normalize(route, raw, d.times.Follow)
	if err != nil {
		return b, err
	}
	if b.Run.StartedAt == nil || b.Run.EndedAt == nil {
		return b, errors.New("source run requires an observation window")
	}
	return b, nil
}

func (d *ingressSource) query(phase string) perimeter.Query {
	at := d.times.Discovery
	switch phase {
	case phaseRepair:
		at = d.times.Repair
	case phaseFollow:
		at = d.times.Follow
	}
	return perimeter.Query{Query: inventory.Query{TenantID: d.scope.TenantID, Region: d.scope.Region, Scope: d.scope.Scope, At: at}, KnownAt: at, MaxAge: time.Duration(d.times.MaxAgeMS) * time.Millisecond}
}

func (d *ingressSource) plan() error {
	r, err := perimeter.Discover(d.query(phaseDiscovery), d.policy, d.batches)
	if err != nil {
		return err
	}
	if len(r.Findings) == 0 {
		return errors.New("an initial asset inventory is required to calculate coverage")
	}
	p := Preview{Targets: []string{}, MissingSources: []string{}, Backup: backup, MaxAgeMS: d.times.MaxAgeMS}
	for _, f := range r.Findings {
		if f.Asset == nil {
			return errors.New("ambiguous asset binding in initial inventory")
		}
		p.Targets = append(p.Targets, f.EndpointID)
		for _, why := range f.Reasons {
			if f.Decision == "needs_evidence" {
				p.MissingSources = append(p.MissingSources, f.EndpointID+"/"+why)
			}
		}
	}
	for _, role := range []string{"asset", "gateway", "external", "business"} {
		if src, ok := d.byRole[role]; ok {
			p.Executors = append(p.Executors, src.AuthorityRef)
		} else {
			p.MissingSources = append(p.MissingSources, role)
		}
	}
	p.ExpectedTasks = len(p.Targets)
	d.preview = p
	return nil
}

func (d *ingressSource) caseID(binding ingest.IngressBinding) (string, error) {
	// Match the independent Go verifier's identity across repair and follow-up.
	return evidence.HashValue(struct {
		Tenant, Region string
		Scope          ingest.Scope
		Binding        ingest.IngressBinding
	}{d.scope.TenantID, d.scope.Region, d.scope.Scope, binding})
}

func (d *ingressSource) assessment(q perimeter.Query, phase string, batches []ingest.Batch, asset ingest.IngressAsset) (perimeter.Verification, error) {
	c, ok := d.changes[asset.EndpointID]
	if !ok || phase == phaseDiscovery || c.IngressBinding != asset.IngressBinding {
		return perimeter.Verification{}, nil
	}
	q.Endpoint = asset.EndpointID
	points := sourceview.Checkpoints{BeforeAt: d.times.Discovery}
	if phase == phaseFollow {
		points.FollowAt, points.FollowKnownAt = q.At, q.KnownAt
		q.At, q.KnownAt = d.times.Repair, d.times.Repair
	}
	return perimeter.Verify(q, points, c, d.policy, batches)
}

func requests(r perimeter.Report, f perimeter.Finding, v perimeter.Verification) []Request {
	coverage := slices.Clone(r.Coverage)
	evidenceRefs := slices.Clone(f.Evidence)
	if v.CaseID != "" {
		coverage = append(coverage, v.BusinessSource)
		for _, check := range v.BusinessChecks {
			if check.Evidence != nil {
				evidenceRefs = append(evidenceRefs, *check.Evidence)
			}
		}
	}
	out := make([]Request, 0, len(coverage))
	for _, c := range coverage {
		req := Request{Role: c.Role, SourceID: c.SourceID, Assignee: c.AuthorityRef, Status: c.State, Run: c.SourceRun}
		if req.Assignee == "" {
			req.Assignee = backup
		}
		for _, obs := range evidenceRefs {
			if obs.Role == c.Role && obs.SourceRun == c.SourceRun {
				req.Observations = append(req.Observations, obs.Observation)
				if obs.ObservedAt.After(req.ObservedAt) {
					req.ObservedAt = obs.ObservedAt
				}
			}
		}
		if req.Status == "reported" && len(req.Observations) == 0 {
			req.Status = "missing"
		}
		if req.Status == "reported" && v.CaseID != "" {
			switch req.Role {
			case "business":
				if v.Reason == "follow_up_revision_requires_review" {
					req.Status = "revision_mismatch"
				} else if slices.ContainsFunc(v.BusinessChecks, func(c perimeter.Check) bool { return c.State == "needs_evidence" }) {
					req.Status = "incomplete"
				}
			case "gateway", "external":
				if req.Role == "gateway" && v.Reason == "effective_revision_mismatch" {
					req.Status = "revision_mismatch"
				} else if v.Reason == "post_change_readback_missing" && !req.ObservedAt.After(v.Change.AppliedAt) ||
					v.Reason == "follow_up_binding_or_evidence_missing" && !req.ObservedAt.After(v.Readback.At) {
					req.Status = "stale_snapshot"
				}
			}
		}
		if req.Status != "reported" {
			req.MissingSince = r.At
		}
		out = append(out, req)
	}
	return out
}

func (d *ingressSource) task(r perimeter.Report, f perimeter.Finding, v perimeter.Verification) (Task, error) {
	if f.Asset == nil {
		return Task{}, errors.New("cannot attach a missing or ambiguous asset to a check")
	}
	a := f.Asset
	id, err := d.caseID(a.IngressBinding)
	if err != nil {
		return Task{}, err
	}
	t := Task{CaseID: id, Check: "ingress", Subject: f.EndpointID, BindingID: a.BindingID, RouteRef: a.RouteRef, Owner: a.OwnerRef, Assignee: a.OwnerRef,
		Decision: f.Decision, At: r.At, KnownAt: r.KnownAt, Requests: requests(r, f, v), Reason: "controls_as_expected"}
	if f.Gateway != nil {
		t.Revision = f.Gateway.EffectiveRevision
	}
	if len(f.Reasons) > 0 {
		t.Reason = f.Reasons[0]
	}
	if v.CaseID != "" {
		if v.CaseID != id {
			return Task{}, errors.New("verifier and dispatch binding differ")
		}
		t.Decision, t.Reason = v.Decision, v.Reason
	}
	switch t.Decision {
	case "expected":
		t.Status = "complete"
	case "ready_to_close":
		t.Status = "ready_to_close"
	case "needs_evidence":
		t.Status = "needs_evidence"
		for _, req := range t.Requests {
			if req.Status != "reported" {
				t.Assignee = req.Assignee
				break
			}
		}
	default:
		t.Status = "assigned"
	}
	return t, nil
}
