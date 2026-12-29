package stream

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

func TestRefundDenseSourcePreference(t *testing.T) {
	s, _ := visibilityStore(t, 428)
	ctx := t.Context()
	if _, err := s.BuildTaskIndex(ctx); err != nil {
		t.Fatal(err)
	}
	before, token := sourceLayoutWitness(t, s)
	at := time.Unix(100, 0).UTC()
	for _, count := range []int{4, 212, 216, 428, 4} {
		known := at.Add(time.Duration((count-1)/4) * time.Second)
		s.visible.Store(nil)
		var baseline QueryTiming
		want, err := s.QueryWithOptions(ctx, "synthetic-0000", at, known, QueryOptions{CompareFull: true, Timing: &baseline})
		if err != nil || !want.ComparedFullReplay || baseline.SourceHeaderOrder != "targeted" || baseline.SourceHeaderSeeks != count {
			t.Fatal("default query did not read the original source prefix", count, baseline, err)
		}
		s.visible.Store(nil)
		var candidate QueryTiming
		got, err := s.QueryWithOptions(ctx, "synthetic-0000", at, known, QueryOptions{CompareFull: true, Timing: &candidate, PreferDenseSourceReads: true})
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Fatal("requested traversal changed the complete compared report", count, err)
		}
		if count < 214 {
			if candidate.SourceHeaderOrder != "targeted" || candidate.SourceHeaderSeeks != count || candidate.SourceHeaderNext != 0 {
				t.Fatal("sparse cutoff switched traversal", count, candidate)
			}
		} else if candidate.SourceHeaderOrder != "requested_dense" || candidate.SourceHeaderNext != count-1 || candidate.SourceHeaderSeeks < 1 || candidate.SourceHeaderSeeks > count {
			t.Fatal("dense cutoff did not traverse the original sorted keys", count, candidate)
		}
		if count == 428 && candidate.SourceHeaderSeeks != 1 {
			t.Fatal("full prefix required multiple original key seeks", candidate)
		}
		checkSourcePhaseBounds(t, baseline)
		checkSourcePhaseBounds(t, candidate)
		wantPage, err := want.FirstPageWithTiming(nil, true)
		if err != nil {
			t.Fatal(err)
		}
		gotPage, err := got.FirstPageWithTiming(nil, true)
		if err != nil || !reflect.DeepEqual(gotPage, wantPage) {
			t.Fatal("checked page differs", count, err)
		}
		var hit QueryTiming
		cached, err := s.QueryWithOptions(ctx, "synthetic-0000", at, known, QueryOptions{CompareFull: true, Timing: &hit})
		if err != nil || !reflect.DeepEqual(cached, got) || hit.SourceHeaderOrder != "" || hit.SourceRead != 0 {
			t.Fatal("exact snapshot cache ownership changed", count, hit, err)
		}
		t.Logf("prefix=%d original seek/next=%d/%d requested=%d/%d exact checked and full replay", count,
			baseline.SourceHeaderSeeks, baseline.SourceHeaderNext, candidate.SourceHeaderSeeks, candidate.SourceHeaderNext)
	}
	if after, id := sourceLayoutWitness(t, s); after != before || id != token {
		t.Fatal("read preference changed original source bytes or transaction")
	}
}

func TestRefundDenseSourcePreferenceRejectsOriginalErrors(t *testing.T) {
	for _, mode := range []string{"foreign", "multiple", "malformed_clock"} {
		t.Run(mode, func(t *testing.T) {
			s, last := visibilityStore(t, 428)
			before := visibilityAt(t, s, last)
			if err := s.db.Update(func(tx *bolt.Tx) error {
				clock, runs := tx.Bucket(timeBucket), tx.Bucket(runsBucket)
				first, _ := clock.Cursor().First()
				final, _ := clock.Cursor().Last()
				if mode == "foreign" {
					var foreign ingest.SourceRun
					if err := json.Unmarshal(runs.Get(first[12:]), &foreign); err != nil {
						return err
					}
					foreign.TenantID = "other"
					return putJSON(runs, bytes.Clone(first[12:]), foreign)
				}
				if err := runs.Put(bytes.Clone(first[12:]), []byte("{")); err != nil {
					return err
				}
				if mode == "malformed_clock" {
					return clock.Put([]byte{255}, nil)
				}
				return runs.Delete(bytes.Clone(final[12:]))
			}); err != nil {
				t.Fatal(err)
			}
			var timing QueryTiming
			if err := s.db.View(func(tx *bolt.Tx) error {
				cutoff := last.Add(time.Hour)
				want, wantErr := s.readVisibleRuns(t.Context(), tx, before.generation, sortableTime(cutoff))
				got, gotErr := s.visibleRuns(t.Context(), tx, before.generation, cutoff, &QueryOptions{Timing: &timing, PreferDenseSourceReads: true})
				if got != nil || want != nil || gotErr == nil || wantErr == nil || gotErr.Error() != wantErr.Error() || reflect.TypeOf(gotErr) != reflect.TypeOf(wantErr) || s.visible.Load() != before {
					t.Fatal("requested traversal published invalid evidence or changed the original first error", gotErr, wantErr)
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if mode == "malformed_clock" {
				if timing.SourceHeaderOrder != "" {
					t.Fatal("malformed clock did not fall back to the chronological reader", timing)
				}
			} else if timing.SourceHeaderOrder != "requested_dense" {
				t.Fatal("error fixture missed requested dense path", timing)
			}
		})
	}
}

// Both branches read every original header in one temporary warmed 428-run
// store. The timed operations exclude setup, open, physical copy and cold I/O.
func BenchmarkRefundDenseSourcePreference(b *testing.B) {
	s, at := visibilityStore(b, 428)
	for _, tc := range []struct {
		name   string
		prefer bool
	}{{"targeted", false}, {"requested", true}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			if err := s.db.View(func(tx *bolt.Tx) error {
				generation := tx.Bucket(metaBucket).Sequence()
				for b.Loop() {
					got, err := s.readDynamicRuns(b.Context(), tx, generation, sortableTime(at), nil, tc.prefer)
					if err != nil {
						return err
					}
					if len(got.batches) != 428 {
						b.Fatal("incomplete source prefix")
					}
				}
				return nil
			}); err != nil {
				b.Fatal(err)
			}
		})
	}
}
