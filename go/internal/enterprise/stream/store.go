// Package stream stores the synthetic refund feed and its task projection in
// one transaction. The stored observations also serve as replay evidence.
package stream

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

var (
	metaBucket = []byte("refund-stream/v1")
	runsBucket = []byte("runs")
	timeBucket = []byte("known-time")
	factBucket = []byte("observations")
	joinBucket = []byte("event-relationships")
	gapBucket  = []byte("source-coverage")
	policyKey  = []byte("scope-and-policy")
)

type Store struct {
	db     *bolt.DB
	policy ingest.Policy
	scope  ingest.Scope
}

func Open(path string, policy ingest.Policy, scope ingest.Scope, readOnly bool) (*Store, error) {
	if scope.Environment == "" || scope.Connector == "" || policy.DataClass != "synthetic" || policy.Purpose != "risk_assessment" {
		return nil, fmt.Errorf("refund stream requires an authorized synthetic connector scope")
	}
	policy.Sources = slices.Clone(policy.Sources)
	policy.CaseOwners = slices.Clone(policy.CaseOwners)
	policy.VerificationReviewers = slices.Clone(policy.VerificationReviewers)
	found := false
	for _, source := range policy.Sources {
		if source.Scope == scope {
			if _, err := policy.Authorize(source.ID, policy.Region); err != nil {
				return nil, err
			}
			found = true
		}
	}
	if !found {
		return nil, fmt.Errorf("refund stream has no registered source in this scope")
	}
	policy.OutputDir = ""
	identity, err := evidence.HashValue(struct {
		Policy ingest.Policy
		Scope  ingest.Scope
	}{policy, scope})
	if err != nil {
		return nil, err
	}
	db, err := bolt.Open(path, 0o600, &bolt.Options{ReadOnly: readOnly, Timeout: 2 * time.Second})
	if err != nil {
		return nil, err
	}
	check := func(tx *bolt.Tx) error {
		meta := tx.Bucket(metaBucket)
		if meta == nil || !bytes.Equal(meta.Get(policyKey), []byte(identity)) {
			return fmt.Errorf("stream scope or current policy changed; replay the source exports into a new store")
		}
		for _, name := range [][]byte{runsBucket, timeBucket, factBucket, joinBucket, gapBucket} {
			if tx.Bucket(name) == nil {
				return fmt.Errorf("incomplete stream state: %s", name)
			}
		}
		return nil
	}
	if readOnly {
		err = db.View(check)
	} else {
		err = db.Update(func(tx *bolt.Tx) error {
			if tx.Bucket(metaBucket) != nil {
				return check(tx)
			}
			for _, name := range [][]byte{metaBucket, runsBucket, timeBucket, factBucket, joinBucket, gapBucket} {
				if _, err := tx.CreateBucket(name); err != nil {
					return err
				}
			}
			return tx.Bucket(metaBucket).Put(policyKey, []byte(identity))
		})
	}
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return &Store{db: db, policy: policy, scope: scope}, nil
}

func (s *Store) Close() error { return s.db.Close() }

type Commit struct {
	Generation   uint64 `json:"generation"`
	SourceRunRef string `json:"source_run_ref,omitempty"`
	Observations int    `json:"observations_added"`
	Replayed     bool   `json:"replayed"`
}

// Append validates an authorized native export before indexing the observations.
// A committed generation contains both the replay data and its event indexes.
func (s *Store) Append(source string, raw []byte, receivedAt time.Time) (Commit, error) {
	route, err := s.policy.Authorize(source, s.policy.Region)
	if err != nil {
		return Commit{}, err
	}
	batch, err := ingest.Normalize(route, raw, receivedAt)
	if err != nil {
		return Commit{}, err
	}
	if batch.Run.Scope != s.scope || !supported(batch.Run.Format) {
		return Commit{}, fmt.Errorf("export is outside this refund feed")
	}
	var key runKey
	if _, err := hex.Decode(key[:], []byte(batch.Run.RunID[len(evidence.HashPrefix):])); err != nil {
		return Commit{}, err
	}
	result := Commit{SourceRunRef: batch.Run.RunID}
	err = s.db.Update(func(tx *bolt.Tx) error {
		meta, runs := tx.Bucket(metaBucket), tx.Bucket(runsBucket)
		if old := runs.Get(key[:]); old != nil {
			var run ingest.SourceRun
			if err := json.Unmarshal(old, &run); err != nil {
				return err
			}
			if run.InputDigest != batch.Run.InputDigest {
				return fmt.Errorf("same stream batch and page carry different evidence")
			}
			result.Generation, result.Replayed = meta.Sequence(), true
			return nil
		}
		if err := putJSON(runs, key[:], batch.Run); err != nil {
			return err
		}
		when := sortableTime(availableAt(batch.Run))
		if err := tx.Bucket(timeBucket).Put(append(when[:], key[:]...), nil); err != nil {
			return err
		}
		facts, joins := tx.Bucket(factBucket), tx.Bucket(joinBucket)
		for i, observation := range batch.Observations {
			var record factKey
			copy(record[:], key[:])
			binary.BigEndian.PutUint64(record[len(key):], uint64(i))
			if err := putJSON(facts, record[:], observation); err != nil {
				return err
			}
			keys, err := relationships(observation)
			if err != nil {
				return err
			}
			for _, field := range keys {
				if err := joins.Put(append(field[:], record[:]...), nil); err != nil {
					return err
				}
			}
		}
		result.Observations = len(batch.Observations)
		result.Generation, err = meta.NextSequence()
		return err
	})
	if err != nil {
		return Commit{}, err
	}
	return result, nil
}

func supported(format string) bool {
	return behaviorFormat(format) || format == ingest.DirectorySchema || format == ingest.TasksSchema || format == ingest.PermissionsSchema
}

func behaviorFormat(format string) bool {
	switch format {
	case ingest.BehaviorTasksSchema, ingest.BehaviorGrantsSchema, ingest.BehaviorInvocationsSchema, ingest.BehaviorLedgerSchema:
		return true
	}
	return false
}

func putJSON(bucket *bolt.Bucket, key []byte, value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return bucket.Put(key, raw)
}
