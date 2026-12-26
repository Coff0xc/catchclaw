package stream

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

type deliveryState struct {
	transaction int
	generation  uint64
	archive     [sha256.Size]byte
}

// Hash a complete bbolt backup in a single read transaction, including
// derived state. A stable generation alone cannot establish idempotency.
func captureDelivery(t *testing.T, s *Store) deliveryState {
	t.Helper()
	var state deliveryState
	if err := s.db.View(func(tx *bolt.Tx) error {
		state.transaction, state.generation = tx.ID(), tx.Bucket(metaBucket).Sequence()
		h := sha256.New()
		if _, err := tx.WriteTo(h); err != nil {
			return err
		}
		copy(state.archive[:], h.Sum(nil))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return state
}

func TestRefundRedeliveryHighBatch(t *testing.T) {
	for _, n := range []int{428, 3007} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			s, item, expected, end := redeliveryFixture(t, n)
			expected.Replayed, expected.Observations = true, 0
			before := captureDelivery(t, s)
			want, first := redeliveryPage(t, s, end)
			visible := s.visible.Load()
			if first != "load" || visible == nil || len(visible.batches) != n {
				t.Fatal("fixture did not load the complete directory and tail")
			}
			for i := range 16 {
				c, err := s.Append(item.Source, item.Data, end.Add(time.Duration(i+1)*time.Minute))
				if err != nil || c != expected {
					t.Fatalf("replay %d = %+v, %v", i, c, err)
				}
				got, state := redeliveryPage(t, s, end)
				if state != "reuse" || visible != s.visible.Load() || !bytes.Equal(got, want) {
					t.Fatalf("replay %d invalidated the directory, tail or page", i)
				}
			}
			event, err := s.QueryWithOptions(t.Context(), redeliveryTask, end, end, QueryOptions{EventOnly: true, CompareFull: true})
			if err != nil || !event.ComparedFullReplay {
				t.Fatalf("event and full replay: %v", err)
			}
			event.ComparedFullReplay = false
			page, err := event.FirstPage()
			if err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(page)
			if err != nil || !bytes.Equal(raw, want) || captureDelivery(t, s) != before {
				t.Fatalf("archive or first page differs from event and full replay: %v", err)
			}
		})
	}
}

// Use the actual export and gap from visibilityRefund at a later receipt
// time. The extra withdrawal is visible at 235, the original only at 240.
func deliveryInputs(t *testing.T, s *Store) (Export, Export, SourceSignal) {
	t.Helper()
	old := redeliveryGrant(t, s, "refund", "withdrawal", redeliveryAt(240))
	fresh := redeliveryGrant(t, s, "refund", "additional", redeliveryAt(235))
	gap := SourceSignal{SourceID: "ledger", State: "gap", At: redeliveryAt(175), KnownAt: redeliveryAt(210), EvidenceRef: "missing"}
	return old, fresh, gap
}

func deliveryPage(t *testing.T, s *Store, known time.Time, revoked, checkpoint bool) []byte {
	t.Helper()
	at := redeliveryAt(190)
	full, err := referenceVisibility(t.Context(), s, at, known)
	if err != nil {
		t.Fatal(err)
	}
	full.ComparedFullReplay = false
	expected, err := full.FirstPage()
	if err != nil {
		t.Fatal(err)
	}
	want, err := json.Marshal(expected)
	if err != nil || slices.Contains(expected.ReasonCodes, "authorization_revoked_at_attempt") != revoked {
		t.Fatalf("expected revoked=%v, got %v, %v", revoked, expected.ReasonCodes, err)
	}
	for _, read := range []bool{false, true} {
		method := s.PageWithReuse
		if read {
			method = s.CheckpointPage
		}
		var timing QueryTiming
		p, err := method(t.Context(), "refund", at, known, QueryOptions{Timing: &timing})
		if err != nil || (timing.Path == "checkpoint") != (read && checkpoint) {
			t.Fatalf("unexpected page path %q, %v", timing.Path, err)
		}
		raw, err := json.Marshal(p)
		if err != nil || !bytes.Equal(raw, want) {
			t.Fatalf("first page differs from independent full replay on %s, %v", timing.Path, err)
		}
	}
	return want
}

func prepareDelivery(t *testing.T, s *Store, known time.Time) {
	t.Helper()
	at := redeliveryAt(190)
	if _, err := s.BuildCheckpoint(t.Context(), at, known); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.PrepareCheckpoint(t.Context(), at, known); err != nil || !ok {
		t.Fatalf("checkpoint unavailable: %v", err)
	}
}

func TestRefundRedeliverySnapshot(t *testing.T) {
	s := visibilityRefund(t)
	old, fresh, gap := deliveryInputs(t, s)
	known, received := redeliveryAt(235), redeliveryAt(360)
	prepareDelivery(t, s, known)
	want := deliveryPage(t, s, known, false, true)
	dir, checkpoint, before := s.visible.Load(), s.checkpoint, captureDelivery(t, s)
	dups := []Export{old, old}
	for i := range 16 {
		results, err := s.AppendBatch(dups, received.Add(time.Duration(i)*time.Minute))
		if err != nil || len(results) != 2 || !results[0].Replayed || results[0].SourceRunRef == "" ||
			results[0].Generation != before.generation || results[0].Observations != 0 || results[0] != results[1] {
			t.Fatalf("delivery %d: %+v, %v", i, results, err)
		}
		if c, err := s.Mark(gap); err != nil || c != (Commit{Replayed: true, Generation: before.generation}) {
			t.Fatalf("gap replay %d: %+v, %v", i, c, err)
		}
	}
	if c, err := s.AppendBatch(nil, received); err != nil || len(c) != 0 {
		t.Fatalf("empty delivery: %+v, %v", c, err)
	}
	conflict := Export{Source: old.Source, Data: bytes.Replace(old.Data, []byte(`"authorization_id":"grant"`), []byte(`"authorization_id":"other"`), 1)}
	if c, err := s.AppendBatch([]Export{fresh, conflict}, received); err == nil || !strings.Contains(err.Error(), "different evidence") || c != nil {
		t.Fatalf("a conflict after a new item must roll back both: %+v, %v", c, err)
	}
	for _, invalid := range [][]Export{
		{old, {Source: "unknown", Data: old.Data}},
		{old, {Source: old.Source, Data: bytes.Replace(old.Data, []byte("trusted"), []byte("other"), 1)}},
		{old, {Source: old.Source, Data: bytes.Replace(old.Data, []byte("unit"), []byte("elsewhere"), 1)}},
	} {
		if c, err := s.AppendBatch(invalid, received); err == nil || c != nil {
			t.Fatalf("rejected batch published progress: %+v, %v", c, err)
		}
	}
	if got := deliveryPage(t, s, known, false, true); !bytes.Equal(got, want) || s.visible.Load() != dir ||
		s.checkpoint != checkpoint || captureDelivery(t, s) != before {
		t.Fatal("no-op or rejected delivery changed a verified snapshot")
	}

	// A real update within the generation must still invalidate the view.
	prepareDelivery(t, s, known)
	repacked := captureDelivery(t, s)
	if repacked.transaction != before.transaction+1 || repacked.generation != before.generation ||
		!bytes.Equal(deliveryPage(t, s, known, false, true), want) || s.visible.Load() == dir || s.checkpoint == checkpoint {
		t.Fatal("same-generation maintenance reused a stale snapshot")
	}
	path := s.db.Path()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, s.policy, s.scope, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if c, err := reopened.Append(old.Source, old.Data, received); err != nil || !c.Replayed ||
		!bytes.Equal(deliveryPage(t, reopened, known, false, true), want) || captureDelivery(t, reopened) != repacked {
		t.Fatalf("writer restart lost the verified checkpoint: %+v, %v", c, err)
	}
	c, err := reopened.AppendBatch([]Export{old, fresh, fresh}, received)
	if err != nil || len(c) != 3 || !c[0].Replayed || c[0].Generation != before.generation ||
		c[1].Replayed || c[1].Observations != 1 || c[1].Generation != before.generation+1 ||
		!c[2].Replayed || c[2].Generation != c[1].Generation || c[2].SourceRunRef != c[1].SourceRunRef ||
		redeliveryTx(t, reopened) != repacked.transaction+1 {
		t.Fatalf("mixed delivery: %+v, %v", c, err)
	}
	deliveryPage(t, reopened, known.Add(-time.Second), false, false)
	deliveryPage(t, reopened, known, true, false)
}

func TestRefundRedeliveryConcurrent(t *testing.T) {
	s := visibilityRefund(t)
	old, fresh, gap := deliveryInputs(t, s)
	known, received := redeliveryAt(235), redeliveryAt(360)
	prepareDelivery(t, s, known)
	wantOld := deliveryPage(t, s, known, false, true)
	before := captureDelivery(t, s)
	const writers, readers = 8, 20
	var wg sync.WaitGroup
	var commits [writers]Commit
	var pages [readers]Page
	var errs [writers + readers]error
	start := make(chan struct{})
	for i := range writers {
		wg.Go(func() {
			<-start
			if c, err := s.Append(old.Source, old.Data, received); err != nil || !c.Replayed {
				errs[i] = fmt.Errorf("old delivery: %+v, %v", c, err)
				return
			}
			commits[i], errs[i] = s.Append(fresh.Source, fresh.Data, received)
			if c, err := s.Mark(gap); err != nil || !c.Replayed {
				errs[i] = fmt.Errorf("gap: %+v, %v", c, err)
			}
		})
	}
	for i := range readers {
		wg.Go(func() {
			<-start
			method := s.PageWithReuse
			if i%2 == 0 {
				method = s.CheckpointPage
			}
			pages[i], errs[writers+i] = method(t.Context(), "refund", redeliveryAt(190), known, QueryOptions{})
		})
	}
	close(start)
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	added := 0
	for _, c := range commits {
		if c.Generation != before.generation+1 || c.SourceRunRef == "" || c.SourceRunRef != commits[0].SourceRunRef || c.Replayed != (c.Observations == 0) {
			t.Fatalf("inconsistent delivery result: %+v", c)
		}
		added += c.Observations
	}
	if added != 1 || redeliveryTx(t, s) != before.transaction+1 {
		t.Fatal("concurrent duplicate writers published multiple updates")
	}
	wantNew := deliveryPage(t, s, known, true, false)
	for _, p := range pages {
		raw, err := json.Marshal(p)
		if err != nil || (!bytes.Equal(raw, wantOld) && !bytes.Equal(raw, wantNew)) {
			t.Fatalf("reader observed a partial update, %v", err)
		}
	}
}

func TestRefundRedeliveryChecksEveryObservation(t *testing.T) {
	s, _ := visibilityStore(t, 0)
	item, _, _ := deliveryInputs(t, s)
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(item.Data, &doc); err != nil {
		t.Fatal(err)
	}
	var rows []json.RawMessage
	if err := json.Unmarshal(doc["records"], &rows); err != nil {
		t.Fatal(err)
	}
	second := bytes.Replace(rows[0], []byte("withdrawal"), []byte("second"), 1)
	var err error
	doc["records"], err = json.Marshal(append(rows, second))
	if err != nil {
		t.Fatal(err)
	}
	item.Data, err = json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if c, err := s.Append(item.Source, item.Data, redeliveryAt(300)); err != nil || c.Observations != 2 {
		t.Fatalf("two-row fixture: %+v, %v", c, err)
	}
	if c, err := s.Append(item.Source, item.Data, redeliveryAt(350)); err != nil || !c.Replayed {
		t.Fatalf("undamaged replay: %+v, %v", c, err)
	}
	if err := s.db.Update(func(tx *bolt.Tx) error {
		facts := tx.Bucket(factBucket)
		id, row := facts.Cursor().Last()
		return facts.Put(bytes.Clone(id), bytes.Replace(row, []byte("refund"), []byte("another"), 1))
	}); err != nil {
		t.Fatal(err)
	}
	before := captureDelivery(t, s)
	if c, err := s.Append(item.Source, item.Data, redeliveryAt(360)); err == nil || !strings.Contains(err.Error(), "observation 1") ||
		c != (Commit{}) || captureDelivery(t, s) != before {
		t.Fatalf("failed to reject changed second row: %+v, %v", c, err)
	}
}

func TestRefundRedeliveryRejectsDamagedOriginal(t *testing.T) {
	for _, damage := range []string{
		"header", "clock", "clock only", "facts only", "missing row", "changed row",
		"extra row", "invalid time", "signal", "identity",
	} {
		t.Run(damage, func(t *testing.T) {
			s, _ := visibilityStore(t, 0)
			old, fresh, gap := deliveryInputs(t, s)
			at := redeliveryAt(360)
			if _, err := s.Append(old.Source, old.Data, at); err != nil {
				t.Fatal(err)
			}
			if _, err := s.Mark(gap); err != nil {
				t.Fatal(err)
			}
			prepareDelivery(t, s, at)
			if err := s.db.Update(func(tx *bolt.Tx) error {
				headers, clocks, rows := tx.Bucket(runsBucket), tx.Bucket(timeBucket), tx.Bucket(factBucket)
				header, raw := headers.Cursor().First()
				clock, _ := clocks.Cursor().First()
				id, row := rows.Cursor().First()
				switch damage {
				case "header":
					return headers.Put(bytes.Clone(header), bytes.Replace(raw, []byte("trusted"), []byte("other"), 1))
				case "clock":
					return clocks.Delete(bytes.Clone(clock))
				case "clock only", "facts only":
					if err := headers.Delete(bytes.Clone(header)); err != nil {
						return err
					}
					if damage == "clock only" {
						return rows.Delete(bytes.Clone(id))
					}
					return clocks.Delete(bytes.Clone(clock))
				case "missing row":
					return rows.Delete(bytes.Clone(id))
				case "changed row":
					return rows.Put(bytes.Clone(id), bytes.Replace(row, []byte("refund"), []byte("another"), 1))
				case "extra row":
					next := bytes.Clone(id)
					next[len(next)-1]++
					return rows.Put(next, bytes.Clone(row))
				case "invalid time":
					return rows.Put(bytes.Clone(id), []byte("{}"))
				case "signal":
					markers := tx.Bucket(gapBucket)
					key, _ := markers.Cursor().First()
					changed := gap
					changed.EvidenceRef = "different"
					return putJSON(markers, bytes.Clone(key), changed)
				case "identity":
					return tx.Bucket(metaBucket).Put(policyKey, []byte("different"))
				}
				return fmt.Errorf("unknown damage")
			}); err != nil {
				t.Fatal(err)
			}
			before := captureDelivery(t, s)
			if damage != "signal" {
				if c, err := s.Append(old.Source, old.Data, at); err == nil || c != (Commit{}) {
					t.Fatalf("accepted damaged replay: %+v, %v", c, err)
				}
			}
			if damage == "signal" || damage == "identity" {
				if c, err := s.Mark(gap); err == nil || c != (Commit{}) {
					t.Fatalf("accepted invalid signal: %+v, %v", c, err)
				}
			}
			if damage == "identity" {
				for _, batch := range [][]Export{nil, {fresh}} {
					if c, err := s.AppendBatch(batch, at); err == nil || c != nil {
						t.Fatalf("stale writer accepted batch: %+v, %v", c, err)
					}
				}
				gap.EvidenceRef = "new"
				if c, err := s.Mark(gap); err == nil || c != (Commit{}) {
					t.Fatalf("stale writer accepted a new marker: %+v, %v", c, err)
				}
			}
			if ok, err := s.PrepareCheckpoint(t.Context(), redeliveryAt(190), at); ok || (damage == "identity" && err == nil) {
				t.Fatalf("reused a stale checkpoint: %t, %v", ok, err)
			}
			if captureDelivery(t, s) != before {
				t.Fatal("failed replay changed the damaged evidence")
			}
		})
	}
}
