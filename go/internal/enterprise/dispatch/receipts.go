package dispatch

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/perimeter"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func (d *ingressSource) externalEvidence(raw []byte, authority string, q perimeter.Query) (ingest.Batch, ingest.IngressObserver, error) {
	var fact ingest.IngressObserver
	p := d.byRole["external"]
	if p.ID == "" || authority != p.AuthorityRef {
		return ingest.Batch{}, fact, errors.New("independent external source is not registered")
	}
	b, err := d.normalize(raw)
	if err != nil {
		return b, fact, err
	}
	if b.Run.SourceID != p.ID || b.Run.Format != ingest.IngressObserverSchema || b.Run.Completeness != "complete" || b.Run.Mode != "full" ||
		b.Run.StartedAt.Before(q.At.Add(-q.MaxAge)) || b.Run.EndedAt.After(q.KnownAt) || len(b.Observations) != 1 {
		return b, fact, errors.New("expected one timely complete external observation")
	}
	o := b.Observations[0]
	if o.ObservedAt == nil || o.ObservedAt.Before(*b.Run.StartedAt) || o.ObservedAt.After(*b.Run.EndedAt) ||
		o.ObservedAt.After(q.At) || ingest.DecodeDocument(o.Facts, &fact) != nil || !fact.Valid() {
		return b, fact, errors.New("invalid external observation")
	}
	return b, fact, nil
}

func (d *ingressSource) identifyRun(s *state, b ingest.Batch) error {
	id, digest := b.Run.RunID, b.Run.InputDigest
	if d.owners != nil && d.owners.observation.Run.RunID == id && d.owners.observation.Run.InputDigest != digest {
		return errors.New("external receipt changed a registered lead")
	}
	for _, registered := range d.batches {
		if registered.Run.RunID == id && registered.Run.InputDigest != digest {
			return errors.New("external receipt changed a registered run")
		}
	}
	if prior, ok := s.RunHashes[id]; ok && prior != digest {
		return errors.New("conflicting receipt for a known source run")
	}
	s.RunHashes[id] = digest
	return nil
}

func pendingExternal(t Task) bool {
	return t.Decision == "needs_evidence" && slices.ContainsFunc(t.Requests, func(r Request) bool {
		return r.Role == "external" && (r.Status == "missing" || r.Status == "not_observed" || r.Status == "stale_snapshot")
	})
}

func (d *ingressSource) supplement(s *state, t Task, in Receipt) (Task, error) {
	q := d.query(s.Phase)
	q.Endpoint = t.Subject
	if in.KnownAt.IsZero() || !in.KnownAt.After(q.At) || in.KnownAt.After(q.At.Add(q.MaxAge)) {
		return Task{}, errors.New("a later knowledge cutoff within the evidence window is required")
	}
	q.KnownAt = in.KnownAt
	b, f, err := d.externalEvidence(in.Export, in.AuthorityRef, q)
	if err != nil {
		return Task{}, err
	}
	if f.EndpointID != t.Subject || f.BindingID != t.BindingID || f.RouteRef != t.RouteRef || in.Revision == "" || in.Revision != t.Revision {
		return Task{}, errors.New("receipt belongs to a different binding or active revision")
	}
	for _, r := range t.Requests {
		if r.Role == "gateway" && b.Observations[0].ObservedAt.Before(r.ObservedAt) {
			return Task{}, errors.New("observation predates the effective gateway revision")
		}
	}
	if err := d.identifyRun(s, b); err != nil {
		return Task{}, err
	}
	// Restrict a single-object complement to this task. Never replace the
	// external snapshot used by other endpoints, even within the same round.
	batches := make([]ingest.Batch, 0, len(d.batches)+1)
	for _, old := range d.batches {
		if old.Run.SourceID == b.Run.SourceID && !old.Run.StartedAt.Before(*b.Run.StartedAt) {
			continue
		}
		batches = append(batches, old)
	}
	batches = append(batches, b)
	r, err := perimeter.Discover(q, d.policy, batches)
	if err != nil {
		return Task{}, err
	}
	found := r.Findings[0]
	if found.Gateway == nil || found.Gateway.EffectiveRevision != t.Revision || found.External == nil || found.External.IngressBinding != f.IngressBinding {
		return Task{}, errors.New("receipt does not resolve this gateway and observer pair")
	}
	v, err := d.assessment(q, s.Phase, batches, *found.Asset)
	if err != nil {
		return Task{}, err
	}
	next, err := d.task(r, found, v)
	if err != nil {
		return Task{}, err
	}
	if next.CaseID != t.CaseID {
		return Task{}, errors.New("receipt changed the case identity")
	}
	var result any = r
	if v.CaseID != "" {
		result = v
	}
	if err := s.bindResult(&next, result); err != nil {
		return Task{}, err
	}
	return next, s.publish(result)
}

func (d *ingressSource) accept(s *state, in *Receipt, now time.Time) error {
	if in == nil || in.Grant != s.Grant {
		return errors.New("a receipt for the active authorization is required")
	}
	i := slices.IndexFunc(s.Tasks, func(t Task) bool { return t.ID == in.TaskID })
	if i < 0 {
		return errors.New("unknown or superseded check")
	}
	t := s.Tasks[i]
	if previous, ok := s.Submitted[t.CaseID]; ok && previous.TaskID == in.TaskID {
		before, _ := evidence.HashValue(previous)
		after, err := evidence.HashValue(in)
		if err == nil && before == after {
			return nil
		}
		return errors.New("conflicting receipt for an already completed check")
	}
	if !pendingExternal(t) || now.Before(t.IssuedAt) || !now.Before(t.ExpiresAt) {
		return errors.New("check is expired or not awaiting external evidence")
	}
	next, err := d.supplement(s, t, *in)
	if err != nil {
		return err
	}
	s.Submitted[t.CaseID] = *in
	next.ID, next.Grant, next.IssuedAt, next.Trigger, next.ExpiresAt = t.ID, t.Grant, t.IssuedAt, t.Trigger, t.ExpiresAt
	next.DueAt = now.Add(escalationDelay)
	s.Tasks[i] = next
	s.record(now, "receipt_accepted", next, next.Decision)
	if next.Status == "assigned" {
		s.record(now, "assigned", next, next.Reason)
	}
	return nil
}

// Reports are Go kernel outputs. Retries keep one copy per canonical result.
func (s *state) publish(value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	key := evidence.HashBytes(raw)
	for _, r := range s.Reports {
		if evidence.HashBytes(r) == key {
			return nil
		}
	}
	s.Reports = append(s.Reports, raw)
	return nil
}
