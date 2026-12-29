package runtimeconnector_test

import (
	"bytes"
	"errors"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"

	rc "github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

// A closed copy may come from a later writer or a recovery tool. Even a
// consistent byte checksum cannot make an unsupported cursor schema safe to
// resume or reserialize. The fixture modifies only its own closed database.
func TestSpoolRecoveryRejectsUnrecognizedCursorEnvelope(t *testing.T) {
	for _, profile := range []string{"otlp", "catalog"} {
		t.Run(profile, func(t *testing.T) {
			var requests atomic.Int32
			wrap := func(next http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					requests.Add(1)
					next.ServeHTTP(w, r)
				})
			}
			var f *spoolFixture
			var publish func(uint64)
			if profile == "otlp" {
				f = newSpool(t, wrap)
				publish = func(sequence uint64) { f.publish(t, sequence, sequence) }
			} else {
				var catalog catalogFixture
				f, catalog = newCatalogSpool(t, "docker", wrap)
				publish = func(sequence uint64) { publishAssetCatalog(t, f, catalog, sequence) }
			}
			publish(1)
			s := f.open(t)
			first := step(t, s, "accepted", 2, false)
			if err := s.Close(); err != nil || requests.Load() != 1 {
				t.Fatal("could not close the accepted first sequence")
			}
			const cursorFile = "state/cursor.db"
			original, err := f.root.ReadFile(cursorFile)
			if err != nil {
				t.Fatal(err)
			}
			publish(2)
			for _, tc := range []struct {
				name string
				edit func([]byte) []byte
			}{
				{"future field", appendCursorMember(`"receipt_contract":{"revision":2}`)},
				{"duplicate sequence", appendCursorMember(`"next_sequence":2`)},
				{"case alias", appendCursorMember(`"Next_Sequence":2`)},
				{"fractional generation", func(raw []byte) []byte {
					return bytes.Replace(raw, []byte(`"generation":1,`), []byte(`"generation":1.0,`), 1)
				}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					f.write(t, cursorFile, original)
					editClosedCursor(t, f.path, tc.edit)
					before, err := f.root.ReadFile(cursorFile)
					if err != nil {
						t.Fatal(err)
					}
					candidate, err := rc.OpenSpool(f.root, nil)
					if err == nil {
						_ = candidate.Close()
						t.Error("unsupported cursor envelope accepted on restart")
					} else if err.Error() != "spool_cursor_unavailable" {
						t.Fatalf("unexpected cursor refusal: %v", err)
					}
					after, err := f.root.ReadFile(cursorFile)
					if err != nil || !bytes.Equal(before, after) || requests.Load() != 1 {
						t.Fatal("rejected cursor changed durable bytes or initiated delivery")
					}
				})
			}
			// Returning the retained compatible copy restores the original
			// sequence and permits exactly one new receiver receipt.
			f.write(t, cursorFile, original)
			s = f.open(t)
			second := step(t, s, "accepted", 3, false)
			if err := s.Close(); err != nil || requests.Load() != 2 || second.ReceivedAt.Before(first.ReceivedAt) {
				t.Fatal("compatible original cursor did not resume the retained sequence")
			}
			snapshot, err := f.store.Snapshot(t.Context(), 4)
			if err != nil || !snapshot.Complete || len(snapshot.Batches) != 2 || snapshot.Sources[0].LastSequence != 2 {
				t.Fatal("receiver did not retain the two original ordered receipts")
			}
		})
	}
}

func appendCursorMember(member string) func([]byte) []byte {
	return func(raw []byte) []byte {
		return append(raw[:len(raw)-1], []byte(","+member+"}")...)
	}
}

func editClosedCursor(t *testing.T, path string, edit func([]byte) []byte) {
	t.Helper()
	db, err := bolt.Open(filepath.Join(path, "state", "cursor.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Update(func(tx *bolt.Tx) error {
		bucket := tx.Bucket([]byte("otlp-spool/v1"))
		original := bucket.Get([]byte("cursor"))
		if len(original) < 2 || original[len(original)-1] != '}' {
			return errors.New("unexpected original cursor format")
		}
		changed := edit(bytes.Clone(original))
		if bytes.Equal(original, changed) {
			return errors.New("recovery fixture did not change cursor bytes")
		}
		if err := bucket.Put([]byte("cursor"), changed); err != nil {
			return err
		}
		return bucket.Put([]byte("checksum"), []byte(evidence.HashBytes(changed)))
	})
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatal("could not construct closed recovery fixture")
	}
}
