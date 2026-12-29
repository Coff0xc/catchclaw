// Package stream stores the synthetic refund feed and its task projection in
// one transaction. The stored observations also serve as replay evidence.
package stream

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"
	"sync/atomic"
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
	db           *bolt.DB
	policy       ingest.Policy
	scope        ingest.Scope
	visible      atomic.Pointer[runSnapshot]
	visibleMu    sync.Mutex
	preloaded    atomic.Pointer[taskCache]
	delta        atomic.Pointer[taskDelta]
	segments     segmentReads
	compact      compactReferenceReads
	identity     string
	checkpointMu sync.Mutex
	checkpoint   *checkpointCache
}

func Open(path string, policy ingest.Policy, scope ingest.Scope, readOnly bool) (*Store, error) {
	return open(path, policy, scope, readOnly, !readOnly)
}

// OpenForTaskIndex checks the existing store before allowing maintenance. It
// must never initialize an empty file or an unrelated database as a feed.
func OpenForTaskIndex(path string, policy ingest.Policy, scope ingest.Scope) (*Store, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() == 0 {
		return nil, fmt.Errorf("task indexing requires an existing refund database")
	}
	return open(path, policy, scope, false, false)
}

func open(path string, policy ingest.Policy, scope ingest.Scope, readOnly, initialize bool) (*Store, error) {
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
	// Opening an existing writer must not commit an empty transaction.
	// A summary for the latest observed transaction remains valid on restart.
	create := false
	err = db.View(func(tx *bolt.Tx) error {
		create = initialize && tx.Bucket(metaBucket) == nil
		if create {
			return nil
		}
		return checkStream(tx, identity)
	})
	if err == nil && create {
		err = db.Update(func(tx *bolt.Tx) error {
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
	return &Store{db: db, policy: policy, scope: scope, identity: identity}, nil
}

func checkStream(tx *bolt.Tx, identity string) error {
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
	return s.AppendWithTiming(source, raw, receivedAt, nil)
}

// AppendWithTiming optionally records the same authorized durable append.
func (s *Store) AppendWithTiming(source string, raw []byte, receivedAt time.Time, timing *AppendTiming) (Commit, error) {
	commits, err := s.AppendBatchWithTiming([]Export{{Source: source, Data: raw}}, receivedAt, timing)
	if err != nil {
		return Commit{}, err
	}
	return commits[0], nil
}

type Export struct {
	Source string
	Data   []byte
}

// A managed bbolt update commits even if the callback made no changes.
// Roll back a verified all-replay under the same writer lock, so no new
// transaction ID invalidates a current checkpoint or source directory.
var errRedelivery = errors.New("all refund evidence already present")

func (s *Store) updateFeed(apply func(*bolt.Tx, *taskDelta) (bool, error)) error {
	err := s.db.Update(func(tx *bolt.Tx) error {
		return s.applyFeed(tx, apply, nil)
	})
	return deliveryUpdateError(err)
}

func deliveryUpdateError(err error) error {
	if errors.Is(err, errRedelivery) {
		return nil
	}
	return err
}

func (s *Store) applyFeed(tx *bolt.Tx, apply func(*bolt.Tx, *taskDelta) (bool, error), timing *AppendTiming) error {
	start := timing.start()
	err := checkStream(tx, s.identity)
	var delta *taskDelta
	if err == nil {
		delta = pendingDelta(tx)
	}
	if timing != nil {
		timing.Metadata = time.Since(start)
	}
	if err != nil {
		return err
	}
	start = timing.start()
	added, err := apply(tx, delta)
	if timing != nil {
		timing.Persist = time.Since(start)
	}
	if err != nil {
		return err
	}
	if !added {
		return errRedelivery
	}
	start = timing.start()
	err = delta.publish(tx)
	if timing != nil {
		timing.Publish = time.Since(start)
	}
	if err != nil {
		return err
	}
	start = timing.start()
	err = carryCompactReferences(tx, delta)
	if timing != nil {
		timing.Carry = time.Since(start)
	}
	return err
}

// AppendBatch amortizes the durable commit over several exports. It preserves
// their individual source identities and publishes no progress on a failed batch.
func (s *Store) AppendBatch(exports []Export, receivedAt time.Time) ([]Commit, error) {
	return s.AppendBatchWithTiming(exports, receivedAt, nil)
}

// AppendBatchWithTiming records one managed transaction, including its durable
// commit or rollback, while preserving the existing atomic delivery contract.
func (s *Store) AppendBatchWithTiming(exports []Export, receivedAt time.Time, timing *AppendTiming) ([]Commit, error) {
	start := timing.start()
	batches, err := s.normalizeExports(exports, receivedAt)
	if timing != nil {
		*timing = AppendTiming{Outcome: "rejected", Normalize: time.Since(start)}
	}
	if err != nil {
		return nil, err
	}
	results := make([]Commit, 0, len(batches))
	err = s.updateFeedWithTiming(func(tx *bolt.Tx, delta *taskDelta) (bool, error) {
		added := false
		for _, batch := range batches {
			result, err := persistRun(tx, batch, delta)
			if err != nil {
				return false, err
			}
			added = added || !result.Replayed
			results = append(results, result)
		}
		return added, nil
	}, timing)
	if err != nil {
		return nil, err
	}
	return results, nil
}

func (s *Store) normalizeExports(exports []Export, receivedAt time.Time) ([]ingest.Batch, error) {
	batches := make([]ingest.Batch, 0, len(exports))
	for _, item := range exports {
		route, err := s.policy.Authorize(item.Source, s.policy.Region)
		if err != nil {
			return nil, err
		}
		batch, err := ingest.Normalize(route, item.Data, receivedAt)
		if err != nil {
			return nil, err
		}
		if batch.Run.Scope != s.scope || !supported(batch.Run.Format) {
			return nil, fmt.Errorf("export is outside this refund feed")
		}
		batches = append(batches, batch)
	}
	return batches, nil
}

func persistRun(tx *bolt.Tx, batch ingest.Batch, delta *taskDelta) (Commit, error) {
	var key runKey
	if _, err := hex.Decode(key[:], []byte(batch.Run.RunID[len(evidence.HashPrefix):])); err != nil {
		return Commit{}, err
	}
	result := Commit{SourceRunRef: batch.Run.RunID}
	meta, runs := tx.Bucket(metaBucket), tx.Bucket(runsBucket)
	if old := runs.Get(key[:]); old != nil {
		if err := verifyRedelivery(tx, key, old, batch); err != nil {
			return Commit{}, err
		}
		result.Generation, result.Replayed = meta.Sequence(), true
		return result, nil
	}
	// A missing header must not turn a partial original into a fresh run.
	when := sortableTime(availableAt(batch.Run))
	clock := append(when[:], key[:]...)
	clocks := tx.Bucket(timeBucket)
	previous, _ := clocks.Cursor().Seek(clock)
	existingFact, _ := tx.Bucket(factBucket).Cursor().Seek(key[:])
	if bytes.Equal(previous, clock) || bytes.HasPrefix(existingFact, key[:]) {
		return Commit{}, fmt.Errorf("orphaned refund evidence without a source header")
	}
	if err := putJSON(runs, key[:], batch.Run); err != nil {
		return Commit{}, err
	}
	if err := clocks.Put(clock, nil); err != nil {
		return Commit{}, err
	}
	facts, joins := tx.Bucket(factBucket), tx.Bucket(joinBucket)
	trackTail := delta != nil && delta.runs != nil && behaviorFormat(batch.Run.Format)
	hash := sha256.New()
	for i, observation := range batch.Observations {
		var record factKey
		copy(record[:], key[:])
		binary.BigEndian.PutUint64(record[len(key):], uint64(i))
		raw, err := json.Marshal(observation)
		if err != nil {
			return Commit{}, err
		}
		if err := facts.Put(record[:], raw); err != nil {
			return Commit{}, err
		}
		if trackTail {
			_, _ = hash.Write(raw)
		}
		keys, err := relationships(observation)
		if err != nil {
			return Commit{}, err
		}
		delta.add(keys)
		for _, field := range keys {
			if err := joins.Put(append(field[:], record[:]...), nil); err != nil {
				return Commit{}, err
			}
		}
	}
	if trackTail {
		if len(delta.runs) >= maxTailRuns {
			delta.runs = nil
		} else {
			delta.runs = append(delta.runs, tailRun{key, [sha256.Size]byte(hash.Sum(nil))})
		}
	}
	generation, err := meta.NextSequence()
	if err != nil {
		return Commit{}, err
	}
	result.Generation, result.Observations = generation, len(batch.Observations)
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
