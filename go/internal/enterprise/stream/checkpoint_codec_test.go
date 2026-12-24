package stream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

func TestCheckpointPublicationRequiresOriginalState(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "checkpoint.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if err := db.Update(func(tx *bolt.Tx) error {
		b, err := tx.CreateBucket(metaBucket)
		if err != nil {
			return err
		}
		if err := b.SetSequence(41); err != nil {
			return err
		}
		if err := b.Put(policyKey, []byte("trusted")); err != nil {
			return err
		}
		b, err = tx.CreateBucket(checkpointBucket)
		if err != nil {
			return err
		}
		return b.Put(checkpointHeader, []byte("earlier"))
	}); err != nil {
		t.Fatal(err)
	}
	for _, failure := range []string{"transaction", "generation", "policy", "abort", "success"} {
		err := db.Update(func(tx *bolt.Tx) error {
			ctx := t.Context()
			c := &checkpointCatalog{Generation: 41, Transaction: tx.ID(), Policy: "trusted"}
			switch failure {
			case "transaction":
				c.Transaction--
			case "generation":
				c.Generation--
			case "policy":
				c.Policy = "other"
			case "abort":
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}
			p := pagePacker{catalog: c}
			return p.commit(ctx, tx, []byte("replacement"))
		})
		if (err == nil) != (failure == "success") {
			t.Fatalf("publication under %s: %v", failure, err)
		}
		if err := db.View(func(tx *bolt.Tx) error {
			want := "earlier"
			if failure == "success" {
				want = "replacement"
			}
			if got := tx.Bucket(checkpointBucket).Get(checkpointHeader); string(got) != want || tx.Bucket(metaBucket).Sequence() != 41 {
				t.Errorf("unexpected state after %s: %s", failure, got)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCheckpointOnlyValidatesRequestedSegments(t *testing.T) {
	db, err := bolt.Open(filepath.Join(t.TempDir(), "checkpoint.db"), 0o600, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	first, second := []byte("first"), []byte("second")
	a, b := sha256.Sum256(first), sha256.Sum256(second)
	cache := &checkpointCache{catalog: checkpointCatalog{Segments: []pageSegment{{Hash: a, Bytes: len(first)}, {Hash: b, Bytes: len(second)}}}, parts: make([]checkpointPart, 2)}
	if err := db.Update(func(tx *bolt.Tx) error {
		dest, err := tx.CreateBucket(checkpointBucket)
		if err != nil {
			return err
		}
		if err := dest.Put(a[:], []byte("wrong")); err != nil {
			return err
		}
		return dest.Put(b[:], second)
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.View(func(tx *bolt.Tx) error {
		bucket := tx.Bucket(checkpointBucket)
		if !bytes.Equal(cache.segment(t.Context(), bucket, 1), second) || !cache.parts[1].valid || cache.parts[0].valid {
			t.Error("a damaged unrequested segment affected another request")
		}
		if cache.segment(t.Context(), bucket, 0) != nil || cache.parts[0].valid {
			t.Error("accepted a corrupt requested segment")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestCheckpointRefusesOversizeDirectoriesAndPages(t *testing.T) {
	p := pagePacker{catalog: &checkpointCatalog{Bytes: maxCheckpointBytes}, sources: map[pageSource]uint32{}}
	page := Page{RootTaskID: "A", FullReportDigest: evidence.HashBytes([]byte("original")), Evidence: []verification.BehaviorCitation{}}
	if err := p.add(page); err == nil || len(p.entries) != 0 {
		t.Fatal("published a page beyond the byte budget")
	}
	p.catalog.Bytes = 0
	p.catalog.Sources = make([]pageSource, maxCheckpointTasks)
	page.Evidence = append(page.Evidence, verification.BehaviorCitation{SourceRunRef: "one-more", ObservationRef: evidence.HashBytes([]byte("obs"))})
	if _, err := p.encode(page); err == nil || len(p.catalog.Sources) != maxCheckpointTasks {
		t.Fatal("exceeded the source budget")
	}
}

func TestCheckpointPageCodecRequiresExactOriginalBytes(t *testing.T) {
	at := time.Unix(100, 0).UTC()
	for _, mode := range []string{"zero", "packed", "opaque"} {
		t.Run(mode, func(t *testing.T) {
			c := checkpointCatalog{PageSchema: firstPageSchema, At: at, KnownAt: at}
			p := pagePacker{catalog: &c, sources: map[pageSource]uint32{}}
			page := Page{Schema: firstPageSchema, RootTaskID: "例-α", At: at, KnownAt: at,
				FullReportDigest: evidence.HashBytes([]byte("report")), Evidence: []verification.BehaviorCitation{}}
			if mode != "zero" {
				for i := range 50 {
					digest := sha256.Sum256([]byte{byte(i)})
					id := evidence.HashPrefix + hex.EncodeToString(digest[:])
					if mode == "opaque" && i == 0 {
						id = "opaque/legacy"
					}
					page.Evidence = append(page.Evidence, verification.BehaviorCitation{ObservationRef: id, SourceRunRef: "run", Revision: "revisión"})
				}
			}
			if err := p.add(page); err != nil {
				t.Fatal(err)
			}
			p.flush()
			segment := p.segments[0]
			part := c.Segments[0]
			key := relation('t', page.RootTaskID)
			got, ok := c.lookup(segment, part, key, page.RootTaskID)
			a, _ := json.Marshal(got)
			b, _ := json.Marshal(page)
			if !ok || !bytes.Equal(a, b) {
				t.Fatalf("codec changed %s", mode)
			}
			if _, ok := c.lookup(segment, part, key, "another"); ok {
				t.Fatal("accepted cross-task row")
			}
			if _, ok := c.lookup(segment[:len(segment)-1], part, key, page.RootTaskID); ok {
				t.Fatal("accepted truncated data")
			}
			for _, offset := range []int{0, sha256.Size, 64, 68, pageEntrySize, len(segment) - 1} {
				bad := bytes.Clone(segment)
				bad[offset] ^= 0xff
				if _, ok := c.lookup(bad, part, key, page.RootTaskID); ok {
					t.Fatalf("accepted changed byte %d", offset)
				}
			}
			if mode == "packed" {
				if len(c.Sources) != 1 {
					t.Fatal("source dictionary did not deduplicate")
				}
				bad := bytes.Clone(segment)
				binary.BigEndian.PutUint32(bad[pageEntrySize+1:], ^uint32(0))
				if _, ok := c.lookup(bad, part, key, page.RootTaskID); ok {
					t.Fatal("invalid source ordinal")
				}
				page.Evidence = append(page.Evidence, page.Evidence[0])
				if _, err := p.encode(page); err == nil {
					t.Fatal("accepted more than fifty references")
				}
			}
		})
	}
}
