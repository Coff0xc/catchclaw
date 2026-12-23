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
	EventID  string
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
	byObservation := map[string][]int{}
	for _, batch := range s.batches {
		run := batch.Run
		if coverage.SourceID == "" || run.SourceID != coverage.SourceID || run.Format != format || run.Scope != s.query.Scope ||
			run.TenantID != s.query.TenantID || run.Region != s.query.Region || !ingest.VisibleAt(run, s.report.KnownAt) {
			continue
		}
		if run.DataClass != s.policy.DataClass || run.Purpose != s.policy.Purpose || run.Schema != ingest.SourceRunSchema {
			return nil, fmt.Errorf("behavior packet outside the authorized contract: %s", run.RunID)
		}
		coverage.add(run)
		if run.StartedAt != nil && (coverage.WindowStart == nil || run.StartedAt.Before(*coverage.WindowStart)) {
			coverage.WindowStart = run.StartedAt
		}
		if run.Completeness == "complete" && run.Mode == "full" && run.EndedAt != nil &&
			(coverage.LastComplete == nil || run.EndedAt.After(*coverage.LastComplete)) {
			coverage.LastComplete = run.EndedAt
		}
		for _, o := range batch.Observations {
			if o.ObservedAt != nil && o.ObservedAt.After(s.query.At) {
				continue
			}
			var value T
			if o.Kind != kind || o.ExternalEventID == "" || o.Scope != run.Scope || o.SourceRunID != run.RunID ||
				ingest.DecodeDocument(o.Facts, &value) != nil || !value.Valid() {
				return nil, fmt.Errorf("malformed %s observation %s", kind, o.ID)
			}
			event := behaviorEvent[T]{Value: value, At: o.ObservedAt, EventID: o.ExternalEventID,
				Proof: BehaviorCitation{ObservationRef: o.ID, SourceRunRef: run.RunID, Revision: o.Revision}, raw: o.Facts}
			repeated := false
			for _, i := range byObservation[o.ID] {
				existing := &out[i]
				if !bytes.Equal(existing.raw, event.raw) || !equalTime(existing.At, event.At) {
					existing.Conflict, event.Conflict = true, true
				} else if existing.Proof == event.Proof {
					repeated = true
				}
			}
			if repeated {
				continue
			}
			byObservation[o.ID] = append(byObservation[o.ID], len(out))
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

func eventCitations[T behaviorFact](items []behaviorEvent[T]) []BehaviorCitation {
	refs := make([]BehaviorCitation, 0, len(items))
	for _, item := range items {
		refs = append(refs, item.Proof)
	}
	return citations(refs)
}
