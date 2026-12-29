package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeconnector"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

func TestAssetCatalogWatch(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	for _, dir := range []string{"registrations", "exports", "credentials", "state"} {
		if err := root.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	readFixture := func(name string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", "internal", "enterprise", "runtimeconnector", "testdata", "asset-catalog", name+".json"))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	policy, err := ingest.ParsePolicy(readFixture("policy"))
	if err != nil {
		t.Fatal(err)
	}
	var registration runtimeconnector.AssetCatalogRegistration
	registrationRaw := readFixture("kubernetes-registration")
	if err := json.Unmarshal(registrationRaw, &registration); err != nil {
		t.Fatal(err)
	}
	policy.Sources = []ingest.Source{registration.Source}
	policyRaw, err := json.Marshal(policy)
	if err != nil || root.WriteFile("policy.json", policyRaw, 0o600) != nil {
		t.Fatal("could not provision registered policy")
	}
	const token = "synthetic-catalog-watch-token-123456789"
	hash := sha256.Sum256([]byte(token))
	actual := time.Now().UTC()
	cfg := livefeed.Config{Policy: policy, Grants: []livefeed.Grant{{SourceID: registration.Source.ID, Generation: 1,
		TokenSHA256: hex.EncodeToString(hash[:]), NotBefore: actual.Add(-time.Hour), ExpiresAt: actual.Add(time.Hour)}}}
	store, err := livefeed.Open(filepath.Join(t.TempDir(), "catalog-watch.db"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	server := httptest.NewServer(store.Handler())
	t.Cleanup(server.Close)
	config, err := json.Marshal(runtimeconnector.Delivery{Schema: runtimeconnector.AssetSpoolSchema, Endpoint: server.URL,
		SourceID: registration.Source.ID, Generation: 1, TokenFile: "credentials/source.token", PollMillis: 100,
		CatalogFormat: registration.Format, TargetRef: registration.TargetRef, Namespace: registration.Namespace})
	if err != nil || root.WriteFile("delivery.json", config, 0o600) != nil || root.WriteFile("credentials/source.token", []byte(token), 0o600) != nil {
		t.Fatal("could not provision catalog delivery configuration")
	}
	var out bytes.Buffer
	var progress runtimeconnector.SpoolProgress
	args := []string{"--watch", ".", "--once"}
	if err := dispatch(t.Context(), root, args, &out, syntheticTime); err != nil || json.Unmarshal(out.Bytes(), &progress) != nil ||
		progress.Code != "waiting_registration" || progress.CatalogHealth.CatalogFormat != registration.Format || progress.CatalogHealth.ConfirmedBatches != 0 {
		t.Fatalf("unexpected empty catalog spool health: %s (%v)", out.String(), err)
	}
	const name = "00000000000000000001.json"
	if root.WriteFile("registrations/"+name, registrationRaw, 0o600) != nil || root.WriteFile("exports/"+name, readFixture("kubernetes"), 0o600) != nil {
		t.Fatal("could not publish catalog pair")
	}
	out.Reset()
	progress = runtimeconnector.SpoolProgress{}
	if err := dispatch(t.Context(), root, args, &out, syntheticTime); err != nil || json.Unmarshal(out.Bytes(), &progress) != nil ||
		progress.Code != "accepted" || progress.NextSequence != 2 || progress.CatalogHealth.ConfirmedBatches != 1 ||
		!progress.CatalogHealth.LastConfirmedAt.Equal(progress.ReceivedAt) || strings.Contains(out.String(), token) {
		t.Fatalf("catalog watch did not receive an authenticated acknowledgement: %s (%v)", out.String(), err)
	}
	confirmed := progress.ReceivedAt
	out.Reset()
	progress = runtimeconnector.SpoolProgress{}
	ctx, cancel := context.WithTimeout(t.Context(), 250*time.Millisecond)
	defer cancel()
	if err := dispatch(ctx, root, []string{"--watch=."}, &out, syntheticTime); err != nil || json.Unmarshal(out.Bytes(), &progress) != nil ||
		progress.Code != "waiting_registration" || progress.NextSequence != 2 || progress.CatalogHealth.ConfirmedBatches != 1 ||
		!progress.CatalogHealth.LastConfirmedAt.Equal(confirmed) || strings.Count(out.String(), "waiting_registration") != 1 {
		t.Fatalf("catalog watch did not recover/stop cleanly: %s (%v)", out.String(), err)
	}
	const cursorPath = "state/cursor.db"
	retained, err := root.ReadFile(cursorPath)
	if err != nil {
		t.Fatal(err)
	}
	// Test-owned closed recovery copies retain valid checksums. The CLI must
	// reject unsupported envelopes without a progress claim or rewrite.
	for _, tc := range []struct {
		name string
		edit func([]byte) []byte
	}{
		{"future field", func(value []byte) []byte {
			return append(bytes.Clone(value[:len(value)-1]), []byte(`,"receipt_contract":{"revision":2}}`)...)
		}},
		{"missing pending state", func(value []byte) []byte {
			return bytes.Replace(value, []byte(`,"pending_projection":""`), nil, 1)
		}},
		{"null pending state", func(value []byte) []byte {
			return bytes.Replace(value, []byte(`"pending_projection":""`), []byte(`"pending_projection":null`), 1)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := root.WriteFile(cursorPath, retained, 0o600); err != nil {
				t.Fatal(err)
			}
			db, err := bolt.Open(filepath.Join(root.Name(), filepath.FromSlash(cursorPath)), 0o600, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = db.Update(func(tx *bolt.Tx) error {
				b := tx.Bucket([]byte("otlp-spool/v1"))
				value := b.Get([]byte("cursor"))
				if len(value) < 2 || value[len(value)-1] != '}' {
					return errors.New("unexpected cursor fixture")
				}
				changed := tc.edit(value)
				if bytes.Equal(changed, value) || !json.Valid(changed) {
					return errors.New("recovery fixture did not change cursor envelope")
				}
				if err := b.Put([]byte("cursor"), changed); err != nil {
					return err
				}
				return b.Put([]byte("checksum"), []byte(evidence.HashBytes(changed)))
			})
			if closeErr := db.Close(); err != nil || closeErr != nil {
				t.Fatal("could not prepare incompatible closed cursor")
			}
			before, err := root.ReadFile(cursorPath)
			if err != nil {
				t.Fatal(err)
			}
			out.Reset()
			if err := dispatch(t.Context(), root, args, &out, syntheticTime); err == nil || err.Error() != "spool_cursor_unavailable" || out.Len() != 0 {
				t.Fatal("catalog watch did not refuse unsupported recovered cursor")
			}
			after, err := root.ReadFile(cursorPath)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatal("CLI rewrote the incompatible cursor")
			}
		})
	}
	if err := root.WriteFile(cursorPath, retained, 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := dispatch(t.Context(), root, args, &out, syntheticTime); err != nil || json.Unmarshal(out.Bytes(), &progress) != nil ||
		progress.Code != "waiting_registration" || progress.NextSequence != 2 || !progress.CatalogHealth.LastConfirmedAt.Equal(confirmed) {
		t.Fatal("CLI lost the compatible recovered cursor")
	}
}
