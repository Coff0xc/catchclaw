package livefeed

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

func TestRunningStoreRetainsOriginalInstanceBinding(t *testing.T) {
	for _, tc := range []struct {
		name, instance string
	}{
		{"bound", evidence.HashBytes([]byte("synthetic runtime instance"))},
		{"standalone", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "feed.db")
			cfg := fixture(fixed)
			clock := func() time.Time { return fixed }
			s, err := openWithInstance(path, cfg, clock, tc.instance)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if s != nil {
					_ = s.Close()
				}
			}()
			ctx := t.Context()
			scope := cfg.Policy.Sources[0].Scope
			scopes := []ingest.Scope{scope}
			first := invoke(t, s, request("alpha", 1, body("alpha", 1)), http.StatusCreated, "accepted")
			before := view(t, s, 0)
			ref := historyReference(t, cfg.Policy, scope, "alpha", "d-1")
			if page, err := s.AssetHistory(ctx, ref, AssetHistoryQuery{}); err != nil || len(page.Versions) != 1 {
				t.Fatal("legacy directory history unavailable before fixture fault", err)
			}
			var original, checksum []byte
			if err := s.db.View(func(tx *bolt.Tx) error {
				b := tx.Bucket(meta)
				original, checksum = bytes.Clone(b.Get(stateKey)), bytes.Clone(b.Get(checksumKey))
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			for _, fault := range []struct {
				name, value string
				want        error
			}{
				{"missing", "", errBinding},
				{"malformed", "invalid", errCorrupt},
				{"foreign", evidence.HashBytes([]byte("separate local synthetic receiver")), errBinding},
			} {
				if fault.value == tc.instance {
					continue
				}
				t.Run(fault.name, func(t *testing.T) {
					// Alter only the fixture-owned manifest metadata, including
					// its checksum, to exercise the independent instance binding.
					s.mu.Lock()
					err := s.db.Update(func(tx *bolt.Tx) error {
						var changed manifest
						if err := json.Unmarshal(original, &changed); err != nil {
							return err
						}
						changed.Instance = fault.value
						raw, err := json.Marshal(changed)
						if err != nil {
							return err
						}
						b := tx.Bucket(meta)
						if err := b.Put(stateKey, raw); err != nil {
							return err
						}
						return b.Put(checksumKey, []byte(evidence.HashBytes(raw)))
					})
					s.mu.Unlock()
					if err != nil {
						t.Fatal(err)
					}
					check := func(err error) {
						t.Helper()
						if !errors.Is(err, fault.want) {
							t.Fatalf("wrong instance failure: %v", err)
						}
					}
					_, err = s.Generation(ctx)
					check(err)
					_, err = s.SourceStates(ctx, scopes)
					check(err)
					_, err = s.SnapshotScoped(ctx, 0, scopes)
					check(err)
					_, err = s.PreflightProgress(ctx, scopes)
					check(err)
					_, err = s.AssetIndexProgress(ctx, scopes)
					check(err)
					_, err = s.AdvanceAssetIndex(ctx, scope)
					check(err)
					_, err = s.AssetHistory(ctx, ref, AssetHistoryQuery{})
					check(err)
					check(s.Reload(cfg))
					invoke(t, s, request("alpha", 2, body("alpha", 2)), http.StatusServiceUnavailable, fault.want.Error())
					s.mu.Lock()
					err = s.db.Update(func(tx *bolt.Tx) error {
						b := tx.Bucket(meta)
						if err := b.Put(stateKey, original); err != nil {
							return err
						}
						return b.Put(checksumKey, checksum)
					})
					s.mu.Unlock()
					if err != nil {
						t.Fatal(err)
					}
					got := view(t, s, 0)
					if got.Generation != before.Generation || len(got.Batches) != 1 ||
						!got.Batches[0].ReceivedAt.Equal(first.ReceivedAt) {
						t.Fatal("rejected instance failure altered the original receipt or generation")
					}
				})
			}
			next := invoke(t, s, request("alpha", 2, body("alpha", 2)), http.StatusCreated, "accepted")
			if next.Sequence != 2 || next.ReceivedAt.IsZero() {
				t.Fatal("exact restored instance did not resume the next receipt")
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			s, err = openWithInstance(path, cfg, clock, tc.instance)
			if err != nil {
				t.Fatal(err)
			}
			got := view(t, s, 0)
			if len(got.Batches) != 2 || got.Sources[0].LastSequence != 2 {
				t.Fatal("reopened receiver did not retain the recovered sequence")
			}
		})
	}
}
