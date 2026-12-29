package verification

import (
	"bytes"
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

type behaviorFact interface {
	Valid() bool
}

type behaviorEvent[T behaviorFact] struct {
	Value    T
	At       *time.Time
	Proof    BehaviorCitation
	raw      []byte
	Conflict bool
}

type behaviorInputs struct {
	tasks       []behaviorEvent[ingest.BehaviorTask]
	grants      []behaviorEvent[ingest.BehaviorGrant]
	invocations []behaviorEvent[ingest.BehaviorInvocation]
	effects     []behaviorEvent[ingest.BehaviorEffect]
}

func (s *behaviorSession) load() (behaviorInputs, error) {
	var out behaviorInputs
	var err error
	out.tasks, err = collectBehavior[ingest.BehaviorTask](s, ingest.BehaviorTasksSchema, ingest.BehaviorTaskKind)
	if err != nil {
		return out, err
	}
	out.grants, err = collectBehavior[ingest.BehaviorGrant](s, ingest.BehaviorGrantsSchema, ingest.BehaviorGrantKind)
	if err != nil {
		return out, err
	}
	out.invocations, err = collectBehavior[ingest.BehaviorInvocation](s, ingest.BehaviorInvocationsSchema, ingest.BehaviorInvocationKind)
	if err != nil {
		return out, err
	}
	out.effects, err = collectBehavior[ingest.BehaviorEffect](s, ingest.BehaviorLedgerSchema, ingest.BehaviorEffectKind)
	return out, err
}

func collectBehavior[T behaviorFact](s *behaviorSession, format, kind string) ([]behaviorEvent[T], error) {
	coverage := BehaviorCoverage{Coverage: Coverage{Format: format, State: "not_configured"}}
	for _, source := range s.policy.Sources {
		if source.Scope != s.query.Scope || source.Schema != format {
			continue
		}
		if _, err := s.policy.Authorize(source.ID, s.query.Region); err != nil {
			return nil, err
		}
		if coverage.SourceID != "" {
			coverage.SourceID, coverage.State = "", "ambiguous_source"
			break
		}
		coverage.SourceID, coverage.State = source.ID, "not_connected"
	}
	var out []behaviorEvent[T]
	byObservation := map[string]int{}
	var additional map[string][]int
	for i := range s.batches {
		batch := &s.batches[i]
		run := &batch.Run
		if coverage.SourceID == "" || run.SourceID != coverage.SourceID || run.Format != format || run.Scope != s.query.Scope ||
			run.TenantID != s.query.TenantID || run.Region != s.query.Region || !ingest.VisibleAt(*run, s.report.KnownAt) {
			continue
		}
		if run.DataClass != s.policy.DataClass || run.Purpose != s.policy.Purpose || run.Schema != ingest.SourceRunSchema {
			return nil, fmt.Errorf("behavior packet outside the authorized contract: %s", run.RunID)
		}
		coverage.add(*run)
		if run.StartedAt != nil && (coverage.WindowStart == nil || run.StartedAt.Before(*coverage.WindowStart)) {
			coverage.WindowStart = run.StartedAt
		}
		if run.Completeness == "complete" && run.Mode == "full" && run.EndedAt != nil &&
			(coverage.LastComplete == nil || run.EndedAt.After(*coverage.LastComplete)) {
			coverage.LastComplete = run.EndedAt
		}
		for j := range batch.Observations {
			o := &batch.Observations[j]
			if o.ObservedAt != nil && o.ObservedAt.After(s.query.At) {
				continue
			}
			var value T
			if o.Kind != kind || o.ExternalEventID == "" || o.Scope != run.Scope || o.SourceRunID != run.RunID ||
				ingest.DecodeDocument(o.Facts, &value) != nil || !value.Valid() {
				return nil, fmt.Errorf("malformed %s observation %s", kind, o.ID)
			}
			event := behaviorEvent[T]{Value: value, At: o.ObservedAt,
				Proof: BehaviorCitation{ObservationRef: o.ID, SourceRunRef: run.RunID, Revision: o.Revision}, raw: o.Facts}
			if first, found := byObservation[o.ID]; found {
				repeated := compareBehaviorObservation(&out[first], &event)
				// Check every earlier distinct citation, even after detecting a
				// repeat. Conflicting content marks both retained events.
				for _, index := range additional[o.ID] {
					repeated = compareBehaviorObservation(&out[index], &event) || repeated
				}
				if repeated {
					continue
				}
				if additional == nil {
					additional = make(map[string][]int)
				}
				additional[o.ID] = append(additional[o.ID], len(out))
			} else {
				// The ordinary case has one citation per observation ID. Only
				// identities with additional distinct citations allocate a list.
				byObservation[o.ID] = len(out)
			}
			if out == nil {
				out = make([]behaviorEvent[T], 0, min(128, len(batch.Observations)))
			}
			out = append(out, event)
		}
	}
	coverage.RunRefs = sortedUnique(coverage.RunRefs)
	s.report.Coverage = append(s.report.Coverage, coverage)
	if coverage.State != "reported" || coverage.Sampling == "sampled" || coverage.Sampling == "unknown" ||
		coverage.LastComplete == nil || coverage.LastComplete.Before(s.query.At) {
		s.finding("source_coverage", s.report.RootTaskID, "unknown", "missing", "source_coverage_incomplete", format)
		if format == ingest.BehaviorLedgerSchema || format == ingest.BehaviorInvocationsSchema {
			s.moneyUnknown = true
		}
	}
	slices.SortFunc(out, func(a, b behaviorEvent[T]) int {
		if timeOrder := compareEventTime(a.At, b.At); timeOrder != 0 {
			return timeOrder
		}
		return compareCitation(a.Proof, b.Proof)
	})
	return out, nil
}

func compareBehaviorObservation[T behaviorFact](existing, incoming *behaviorEvent[T]) bool {
	if !bytes.Equal(existing.raw, incoming.raw) || !equalTime(existing.At, incoming.At) {
		existing.Conflict, incoming.Conflict = true, true
		return false
	}
	return existing.Proof == incoming.Proof
}

func eventCitations[T behaviorFact](items []*behaviorEvent[T]) []BehaviorCitation {
	refs := make([]BehaviorCitation, 0, len(items))
	for _, item := range items {
		refs = append(refs, item.Proof)
	}
	slices.SortFunc(refs, compareCitation)
	return slices.Compact(refs)
}
