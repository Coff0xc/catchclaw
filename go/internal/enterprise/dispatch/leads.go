package dispatch

import (
	_ "embed"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

//go:embed lead.json
var sampleOwnership []byte

// The owner and account confirmation are operator-controlled inputs. Neither
// the external observation nor a user-provided display name establishes them.
type ownership struct {
	AccountRef   string          `json:"account_ref"`
	NotBefore    time.Time       `json:"not_before"`
	NotAfter     time.Time       `json:"not_after"`
	Confirmation Claim           `json:"confirmation"`
	Registration json.RawMessage `json:"registration"`
	Observation  json.RawMessage `json:"observation"`
	asset        ingest.IngressAsset
	registration ingest.Batch
	observation  ingest.Batch
}

func (d *ingressSource) prepareLeads(raw []byte) error {
	external, assets := d.byRole["external"], d.byRole["asset"]
	if len(raw) == 0 {
		if d.scope.TenantID != "example-enterprise" || d.scope.Region != "eu-demo" || d.scope.Environment != "prod-sim" ||
			d.scope.Connector != "public-ingress" || external.ID != "external" || assets.ID != "assets" {
			return nil
		}
		raw = sampleOwnership
	}
	var o ownership
	if err := ingest.DecodeDocument(raw, &o); err != nil {
		return err
	}
	reg, err := d.normalize(o.Registration)
	if err != nil || reg.Run.SourceID != assets.ID || reg.Run.Completeness != "complete" || reg.Run.Mode != "full" || len(reg.Observations) != 1 ||
		ingest.DecodeDocument(reg.Observations[0].Facts, &o.asset) != nil || !o.asset.Valid() {
		return errors.New("expected an independent registered asset snapshot")
	}
	c := o.Confirmation
	if !ingest.EvidenceReference(o.AccountRef) || c.AccountRef != o.AccountRef || !ingest.EvidenceReference(c.ConfirmationRef) ||
		o.NotBefore.IsZero() || !o.NotBefore.Before(o.NotAfter) || c.Owner != o.asset.OwnerRef || c.RegistrationRef != o.asset.AssetRef ||
		strings.EqualFold(c.Owner, external.AuthorityRef) || strings.EqualFold(c.Owner, assets.AuthorityRef) {
		return errors.New("unconfirmed account, owner or registration")
	}
	b, fact, err := d.externalEvidence(o.Observation, external.AuthorityRef, d.query(phaseDiscovery))
	if err != nil || fact.IngressBinding != o.asset.IngressBinding {
		return errors.New("lead and approved registration have different origins or bindings")
	}
	o.registration, o.observation = reg, b
	d.owners = &o
	return nil
}

func (o *ownership) permits(binding ingest.IngressBinding, q perimeter.Query) bool {
	return o != nil && o.asset.IngressBinding == binding && !q.At.Before(o.NotBefore) && q.At.Before(o.NotAfter) &&
		!o.registration.Run.EndedAt.After(q.At) && !o.registration.Run.StartedAt.Before(q.At.Add(-q.MaxAge))
}

func (l Lead) binding() ingest.IngressBinding {
	return ingest.IngressBinding{EndpointID: l.Subject, BindingID: l.BindingID, RouteRef: l.RouteRef}
}

func (d *ingressSource) observe(s *state, obs ingest.Observation, binding ingest.IngressBinding, now time.Time) error {
	if obs.ObservedAt == nil {
		return errors.New("external observation has no effective time")
	}
	for _, task := range s.Tasks {
		if task.Subject == binding.EndpointID && task.RouteRef == binding.RouteRef && task.BindingID == binding.BindingID {
			return nil
		}
	}
	id, err := d.caseID(binding)
	if err != nil {
		return err
	}
	for i := range s.Leads {
		l := &s.Leads[i]
		if l.ID != id {
			continue
		}
		if obs.ObservedAt.Before(l.FirstSeen) {
			l.FirstSeen = *obs.ObservedAt
			s.log(now, "earlier_observation", l.Subject, obs.ID)
		}
		if !obs.ObservedAt.After(l.LastSeen) {
			return nil
		}
		l.EvidenceRef, l.LastSeen = obs.ID, *obs.ObservedAt
		if l.Status == "excluded" {
			l.Status, l.Reason, l.ExcludedUntil = "pending", "new_observation", time.Time{}
		}
		s.log(now, "lead_updated", l.Subject, obs.ID)
		return nil
	}
	l := Lead{ID: id, Subject: binding.EndpointID, BindingID: binding.BindingID, RouteRef: binding.RouteRef,
		Provider: d.byRole["external"].AuthorityRef, FirstSeen: *obs.ObservedAt, LastSeen: *obs.ObservedAt,
		Status: "pending", Reason: "unregistered_binding", Owner: d.byRole["asset"].AuthorityRef, EvidenceRef: obs.ID,
		Claimable: d.owners.permits(binding, d.query(s.Phase))}
	s.Leads = append(s.Leads, l)
	s.log(now, "lead_received", l.Subject, obs.ID)
	return nil
}

func (d *ingressSource) collectLeads(s *state, now time.Time) error {
	q := d.query(s.Phase)
	for i, l := range s.Leads {
		s.Leads[i].Claimable = d.owners.permits(l.binding(), q)
	}
	if d.owners != nil && !d.owners.observation.Run.StartedAt.Before(q.At.Add(-q.MaxAge)) {
		o := d.owners
		if err := d.observe(s, o.observation.Observations[0], o.asset.IngressBinding, now); err != nil {
			return err
		}
	}
	// Unregistered rows in a normal external export must not disappear merely
	// because perimeter.Discover enumerates the registered inventory.
	latest, err := sourceview.Read[ingest.IngressObserver](evidenceQuery(q), d.policy, d.batches, "external", ingest.IngressObserverSchema, ingest.IngressObserverKind)
	if err != nil || latest.Coverage.State != "reported" {
		return err
	}
	for _, b := range d.batches {
		if b.Run.RunID != latest.Coverage.SourceRun {
			continue
		}
		for i, obs := range b.Observations {
			if err := d.observe(s, obs, latest.Rows[i].Fact.IngressBinding, now); err != nil {
				return err
			}
		}
	}
	return nil
}

func (d *ingressSource) manageLead(s *state, c Command, now time.Time) error {
	if c.Action == "observe" {
		in := c.Observation
		if in == nil || in.Grant != s.Grant {
			return errors.New("current grant required for external evidence")
		}
		b, obs, err := d.externalEvidence(in.Export, in.AuthorityRef, d.query(s.Phase))
		if err != nil {
			return err
		}
		if err := d.identifyRun(s, b); err != nil {
			return err
		}
		if s.Phase == phaseReady {
			assets, err := sourceview.Read[ingest.IngressAsset](evidenceQuery(d.query(s.Phase)), d.policy, d.batches, "asset", ingest.IngressAssetsSchema, ingest.IngressAssetKind)
			if err != nil {
				return err
			}
			for _, a := range assets.Rows {
				if a.Fact.IngressBinding == obs.IngressBinding {
					return errors.New("registered objects require a task receipt")
				}
			}
		}
		return d.observe(s, b.Observations[0], obs.IngressBinding, now)
	}
	i := slices.IndexFunc(s.Leads, func(v Lead) bool { return v.ID == c.LeadID })
	if i < 0 {
		return errors.New("unknown lead ID")
	}
	l := &s.Leads[i]
	if c.Action == "exclude" {
		if l.Status != "pending" || !ingest.EvidenceReference(c.Reason) {
			return errors.New("exclusion needs a pending lead and a reason code")
		}
		l.Status, l.Reason, l.ExcludedUntil = "excluded", c.Reason, now.Add(24*time.Hour)
		s.log(now, "lead_excluded", l.Subject, c.Reason)
		return nil
	}
	if l.Status != "pending" || !d.owners.permits(l.binding(), d.query(s.Phase)) {
		return errors.New("no valid binding, account and owner confirmation for this lead")
	}
	approval := d.owners.Confirmation
	if c.Claim != nil && *c.Claim != approval {
		return errors.New("ownership evidence differs from the independent registration")
	}
	if slices.Contains(s.Preview.Targets, l.Subject) {
		return errors.New("changed binding requires a new inventory revision")
	}
	l.Status, l.Owner, l.Reason, l.Claim = "claimed", approval.Owner, "ownership_confirmed", &approval
	l.ClaimGrant = s.Grant
	s.Preview.Targets = append(s.Preview.Targets, l.Subject)
	slices.Sort(s.Preview.Targets)
	s.Preview.ExpectedTasks = len(s.Preview.Targets)
	s.log(now, "lead_claimed", l.Subject, approval.ConfirmationRef)
	return nil
}

func (d *ingressSource) claimedReport(q perimeter.Query, l Lead) (perimeter.Report, error) {
	if !d.owners.permits(l.binding(), q) {
		return perimeter.Report{}, errors.New("claimed asset registration expired")
	}
	q.Endpoint = l.Subject
	batches := []ingest.Batch{d.owners.registration, d.owners.observation}
	for _, b := range d.batches {
		if b.Run.SourceID == d.byRole["gateway"].ID {
			batches = append(batches, b)
		}
	}
	return perimeter.Discover(q, d.policy, batches)
}
