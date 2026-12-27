package crossplatform_test

import (
	"reflect"
	"testing"
	"time"

	cp "github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// Differential coverage against the existing raw evaluator. This reader uses
// raw fixture receipts and independently applies both temporal bounds.
func TestProjectedEvaluatorMatchesRawCoverage(t *testing.T) {
	for name, edit := range map[string]func(*fixture){
		"linked":          func(f *fixture) {},
		"gap":             func(f *fixture) { f.snapshot.Sources[5].Gap = true },
		"inactive":        func(f *fixture) { f.snapshot.Sources[5].Active = false },
		"sampled":         func(f *fixture) { f.snapshot.Batches[1].Batch.Run.Sampling = "partial" },
		"before receipt":  func(f *fixture) { f.query.At = when(4); f.query.KnownAt = when(5) },
		"mapping expired": func(f *fixture) { f.set.Mappings[1].ValidUntil = when(5) },
		"mapping late":    func(f *fixture) { f.set.Mappings[1].KnownAt = when(11) },
		"cutoff earlier":  func(f *fixture) { f.query.At = when(1) },
		"mapping revoked": func(f *fixture) { f.set.Mappings[1].Revoked = true },
	} {
		t.Run(name, func(t *testing.T) {
			f := testFixture()
			f.load(t)
			edit(f)
			want := f.evaluate(t)
			meta := f.snapshot
			meta.Complete = false
			meta.Batches = nil
			got, err := cp.EvaluateProjected(meta, f.policy, f.set, f.query, true, func(source ingest.Source, role string, mapping cp.MappingState, q cp.Query) (cp.ProjectedSource, error) {
				p := cp.ProjectedSource{PrefixComplete: true}
				for _, r := range f.snapshot.Batches {
					if r.Batch.Run.SourceID != source.ID {
						continue
					}
					if r.ReceivedAt.After(q.KnownAt) {
						if p.NextReceivedAt.IsZero() || r.ReceivedAt.Before(p.NextReceivedAt) {
							p.NextReceivedAt = r.ReceivedAt
						}
						continue
					}
					p.VisibleBatches++
					p.LastReceivedAt = r.ReceivedAt
					complete, sampled, invalid := cp.ReceiptQuality(r)
					p.PrefixComplete = p.PrefixComplete && complete
					p.Sampled = p.Sampled || sampled
					p.InvalidObservation = p.InvalidObservation || invalid
					if mapping.Status != "current" {
						continue
					}
					for n, o := range r.Batch.Observations {
						if o.ObservedAt == nil || o.ObservedAt.After(q.At) || o.ObservedAt.Before(mapping.Current.ValidFrom) {
							continue
						}
						p.Rows = append(p.Rows, cp.ProjectedObservation{Observation: o, Ordinal: uint32(n), Citation: cp.Citation{
							Scope: o.Scope, SourceID: source.ID, Sequence: r.Sequence, SourceRunRef: r.Batch.Run.RunID, ObservationRef: o.ID,
							Revision: o.Revision, At: o.ObservedAt.UTC(), KnownAt: r.ReceivedAt.UTC()}})
					}
				}
				return p, nil
			})
			if err != nil || !reflect.DeepEqual(want, got) {
				t.Fatalf("projected result differs from raw: want %+v got %+v error %v", want, got, err)
			}
		})
	}
}

func TestProjectedReadyRejectsOmittedKnownReceipt(t *testing.T) {
	f := testFixture()
	f.load(t)
	meta := f.snapshot
	meta.Complete = false
	meta.Batches = nil
	if _, err := cp.EvaluateProjected(meta, f.policy, f.set, f.query, true, func(source ingest.Source, role string, mapping cp.MappingState, q cp.Query) (cp.ProjectedSource, error) {
		return cp.ProjectedSource{PrefixComplete: true, NextReceivedAt: q.KnownAt.Add(-time.Second)}, nil
	}); err == nil {
		t.Fatal("known receipt omission accepted as ready")
	}
}
