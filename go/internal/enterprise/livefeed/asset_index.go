package livefeed

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
	bolt "go.etcd.io/bbolt"
)

const (
	AssetPageSchema       = "catchclaw.runtime-asset-page/v1"
	MaxAssetPageLimit     = 200
	assetIndexBatchLimit  = 128
	assetIndexByteLimit   = 4 << 20
	assetIndexRecordLimit = 2048
	assetRowLimit         = 64 << 10
	assetRowDigestLen     = len(evidence.HashPrefix) + 64
	assetRowSequenceLen   = 8
	assetPageBytes        = 2 << 20
	assetPageScanLimit    = 4096
	assetHistoryScanLimit = 8192
)

const (
	ErrAssetViewChanged reason = "asset_view_changed"
	ErrAssetQuery       reason = "invalid_asset_query"
)

var (
	// v2 adds the original receipt sequence to each checksummed version.
	// Leave v1 derived rows and all original receipts intact for old readers.
	assetRoot       = []byte("livefeed/assets/v2")
	assetWriter     = []byte("writer")
	assetEpoch      = []byte("epoch")
	assetRows       = []byte("assets")
	assetIdentities = []byte("identities")
	assetSource     = []byte("source")
	assetVersions   = []byte("versions")
)

// AssetQuery selects the effective and receiver-known cutoffs. A continuation
// includes the initial page's generation, both cutoffs and prior NextAfter.
type AssetQuery struct {
	Limit      int       `json:"limit,omitempty"`
	AfterID    string    `json:"after_id,omitempty"`
	Generation uint64    `json:"generation,omitempty"`
	At         time.Time `json:"at,omitzero"`
	KnownAt    time.Time `json:"known_at,omitzero"`
}

type AssetSource struct {
	SourceID       string    `json:"source_id"`
	Active         bool      `json:"active"`
	Gap            bool      `json:"gap"`
	LastSequence   uint64    `json:"last_sequence"`
	IndexedThrough uint64    `json:"indexed_through"`
	LastReceivedAt time.Time `json:"last_received_at,omitzero"`
	KnownCoverage  bool      `json:"known_coverage"`
}

type AssetPage struct {
	Schema                   string             `json:"schema"`
	Scope                    ingest.Scope       `json:"scope"`
	Generation               uint64             `json:"generation"`
	CapturedAt               time.Time          `json:"captured_at"`
	At                       time.Time          `json:"at"`
	KnownAt                  time.Time          `json:"known_at"`
	Complete                 bool               `json:"complete"`
	IndexReady               bool               `json:"index_ready"`
	PendingBatches           uint64             `json:"pending_batches"`
	QueryBudgetExceeded      bool               `json:"query_budget_exceeded"`
	ClassificationRuleDigest string             `json:"classification_rule_digest"`
	Sources                  []AssetSource      `json:"sources"`
	Assets                   []assetgraph.Asset `json:"assets"`
	NextAfter                string             `json:"next_after,omitempty"`
}

type assetPoint struct {
	Sequence        uint64
	Generation      uint64
	GrantGeneration uint64
	ReceivedAt      time.Time
	FirstReceivedAt time.Time
}

type assetState struct {
	Points     map[string]assetPoint `json:"points"`
	NextSource string                `json:"next_source,omitempty"`
}

func inventorySource(source ingest.Source) bool {
	return source.Schema == ingest.DirectorySchema || source.Schema == ingest.AssetInventorySchema
}

// Source commits and other understood index writes preserve this marker.
// A writer unaware of the index invalidates it; a fresh epoch then rebuilds
// from immutable receipts without rewriting a potentially large old index.
func markAssetIndexWrite(tx *bolt.Tx) error {
	root := tx.Bucket(assetRoot)
	if root == nil || !bytes.Equal(root.Get(assetWriter), generationKey(uint64(tx.ID()-1))) {
		return nil
	}
	return root.Put(assetWriter, generationKey(uint64(tx.ID())))
}

type assetIndex struct {
	bucket *bolt.Bucket
}

func openAssetIndex(tx *bolt.Tx, m *manifest, scope ingest.Scope) (assetIndex, error) {
	root := tx.Bucket(assetRoot)
	committed := tx.ID()
	if tx.Writable() {
		committed--
	}
	if root == nil || !bytes.Equal(root.Get(assetWriter), generationKey(uint64(committed))) {
		if !tx.Writable() {
			return assetIndex{}, nil
		}
		if root == nil {
			var err error
			root, err = tx.CreateBucket(assetRoot)
			if err != nil {
				return assetIndex{}, err
			}
		}
		if err := root.Put(assetEpoch, generationKey(uint64(tx.ID()))); err != nil {
			return assetIndex{}, err
		}
	}
	epoch := root.Get(assetEpoch)
	if len(epoch) != 8 {
		return assetIndex{}, errCorrupt
	}
	id, err := evidence.HashValue(struct {
		Binding, Instance string
		Scope             ingest.Scope
		Epoch             []byte
		Classification    string
	}{m.Binding, m.Instance, scope, epoch, assetgraph.ClassificationRuleDigest()})
	if err != nil {
		return assetIndex{}, err
	}
	if !tx.Writable() {
		return assetIndex{bucket: root.Bucket([]byte(id))}, nil
	}
	if err := root.Put(assetWriter, generationKey(uint64(tx.ID()))); err != nil {
		return assetIndex{}, err
	}
	bucket, err := root.CreateBucketIfNotExists([]byte(id))
	if err != nil {
		return assetIndex{}, err
	}
	for _, key := range [][]byte{assetRows, assetIdentities} {
		if _, err := bucket.CreateBucketIfNotExists(key); err != nil {
			return assetIndex{}, err
		}
	}
	return assetIndex{bucket: bucket}, nil
}

func (i assetIndex) load() (assetState, error) {
	state := assetState{Points: make(map[string]assetPoint)}
	if i.bucket == nil {
		return state, nil
	}
	if i.bucket.Bucket(assetRows) == nil || i.bucket.Bucket(assetIdentities) == nil {
		return assetState{}, errCorrupt
	}
	if err := checkpointIndex(i).Get("asset", "state", &state); err != nil {
		return assetState{}, err
	}
	if len(state.Points) == 0 || len(state.Points) > MaxSources {
		return assetState{}, errCorrupt
	}
	return state, nil
}

// timeKey orders timestamps by signed Unix seconds, then by nanoseconds.
func timeKey(at time.Time) []byte {
	key := binary.BigEndian.AppendUint64(nil, uint64(at.Unix())^(1<<63))
	return binary.BigEndian.AppendUint32(key, uint32(at.Nanosecond()))
}

func assetVersionKey(a assetgraph.Asset, generation uint64) []byte {
	key := append(timeKey(a.ObservedAt), timeKey(a.ReceivedAt)...)
	key = binary.BigEndian.AppendUint64(key, generation)
	return append(key, []byte(a.ObservationID)...)
}

func (i assetIndex) put(a assetgraph.Asset, r record, scope ingest.Scope) error {
	if !evidence.IsHash(a.AssetID) || !evidence.IsHash(a.ObservationID) || a.SourceID != r.SourceID ||
		a.Scope != scope || a.SourceRunID != r.RunID || !a.ReceivedAt.Equal(r.ReceivedAt) || a.ObservedAt.IsZero() || r.Sequence == 0 {
		return errCorrupt
	}
	identities := i.bucket.Bucket(assetIdentities)
	identity := []byte(a.ObservationID)
	if prior := identities.Get(identity); prior != nil {
		// Repeated full exports retain the first receiver-known time and
		// original witness. The receiver already checked observation identity.
		if !bytes.Equal(prior, []byte(a.AssetID)) {
			return errCorrupt
		}
		return nil
	}
	sourceRows, err := i.bucket.Bucket(assetRows).CreateBucketIfNotExists([]byte(a.SourceID))
	if err != nil {
		return err
	}
	row, err := sourceRows.CreateBucketIfNotExists([]byte(a.AssetID))
	if err != nil {
		return err
	}
	if src := row.Get(assetSource); src != nil && string(src) != a.SourceID {
		return errCorrupt
	}
	if err := row.Put(assetSource, []byte(a.SourceID)); err != nil {
		return err
	}
	versions, err := row.CreateBucketIfNotExists(assetVersions)
	if err != nil {
		return err
	}
	data, err := json.Marshal(a)
	if err != nil || len(data) > assetRowLimit {
		return errCorrupt
	}
	key := assetVersionKey(a, r.Generation)
	if versions.Get(key) != nil {
		return errCorrupt
	}
	value := append(binary.BigEndian.AppendUint64(nil, r.Sequence), data...)
	digest := evidence.HashBytes(append(bytes.Clone(key), value...))
	if err := versions.Put(key, append([]byte(digest), value...)); err != nil {
		return err
	}
	return identities.Put(identity, []byte(a.AssetID))
}

func assetCoverage(m *manifest, policy ingest.Policy, state assetState, page *AssetPage) error {
	page.PendingBatches = 0
	page.Complete = true
	page.Sources = []AssetSource{}
	registered := make(map[string]bool)
	for _, source := range policy.Sources {
		if !inventorySource(source) {
			continue
		}
		registered[source.ID] = true
		p := m.Sources[source.ID]
		point := state.Points[source.ID]
		if point.Sequence > p.Sequence || point.Generation > p.LastReceipt || point.GrantGeneration > p.GrantGeneration ||
			point.ReceivedAt.After(p.ReceivedAt) || point.Sequence == p.Sequence &&
			(point.Generation != p.LastReceipt || !point.ReceivedAt.Equal(p.ReceivedAt)) ||
			point.Sequence != 0 && (point.Generation == 0 || point.GrantGeneration == 0 || point.ReceivedAt.IsZero() ||
				point.FirstReceivedAt.IsZero() || point.FirstReceivedAt.After(point.ReceivedAt)) ||
			point.Sequence == 0 && (point.Generation != 0 || point.GrantGeneration != 0 || !point.ReceivedAt.IsZero() || !point.FirstReceivedAt.IsZero()) {
			return errCorrupt
		}
		entry := AssetSource{SourceID: source.ID, Active: p.active(page.CapturedAt)}
		if entry.Active {
			entry.Gap = p.GapThrough > p.Sequence
			entry.LastSequence, entry.IndexedThrough, entry.LastReceivedAt = p.Sequence, point.Sequence, p.ReceivedAt
			entry.KnownCoverage = !entry.Gap && firstKnown(point, page.KnownAt)
		}
		if !entry.Active || entry.Gap || p.Sequence == 0 {
			page.Complete = false
		} else {
			page.PendingBatches += p.Sequence - point.Sequence
			page.Complete = page.Complete && entry.KnownCoverage
		}
		page.Sources = append(page.Sources, entry)
	}
	for source := range state.Points {
		if !registered[source] {
			return errCorrupt
		}
	}
	if state.NextSource != "" && !registered[state.NextSource] {
		return errCorrupt
	}
	page.IndexReady = page.PendingBatches == 0
	page.Complete = page.Complete && page.IndexReady && len(page.Sources) != 0
	return nil
}

func (s *Store) advanceAssets(ctx context.Context, m *manifest, policy ingest.Policy, state *assetState, page AssetPage) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		index, err := openAssetIndex(tx, m, page.Scope)
		if err != nil {
			return err
		}
		var applied, size, observations int
		heads := m.metadata(policy, page.CapturedAt)
		var sources []ingest.Source
		start := 0
		for _, source := range policy.Sources {
			if inventorySource(source) {
				if source.ID == state.NextSource {
					start = len(sources)
				}
				sources = append(sources, source)
			}
		}
		for offset := range len(sources) {
			indexInScope := (start + offset) % len(sources)
			source := sources[indexInScope]
			p := m.Sources[source.ID]
			if !p.active(page.CapturedAt) || p.GapThrough > p.Sequence {
				continue
			}
			point := state.Points[source.ID]
			for point.Sequence < p.Sequence {
				if applied >= assetIndexBatchLimit {
					break
				}
				if err := ctx.Err(); err != nil {
					return err
				}
				r, err := readRecord(tx, source.ID, point.Sequence+1)
				if err != nil {
					return err
				}
				if r.Previous != point.Generation || r.GrantGeneration > p.GrantGeneration || r.Generation > p.LastReceipt ||
					r.ReceivedAt.Before(point.ReceivedAt) || r.ReceivedAt.After(p.ReceivedAt) ||
					r.Sequence == p.Sequence && (r.Generation != p.LastReceipt || !r.ReceivedAt.Equal(p.ReceivedAt)) {
					return errCorrupt
				}
				if applied != 0 && (size+r.BatchBytes > assetIndexByteLimit || observations+r.Observations > assetIndexRecordLimit) {
					break
				}
				received, err := r.received(tx)
				if err != nil {
					return err
				}
				view := heads
				view.Batches = []runtimeview.ReceivedBatch{received}
				if view.Validate(policy) != nil {
					return errCorrupt
				}
				projected, err := assetgraph.ProjectBatch(received.Batch)
				if err != nil {
					return errCorrupt
				}
				for _, a := range projected {
					if err := index.put(a, r, page.Scope); err != nil {
						return err
					}
				}
				if point.Sequence == 0 {
					point.FirstReceivedAt = r.ReceivedAt
				}
				point.Sequence, point.Generation, point.GrantGeneration, point.ReceivedAt = r.Sequence, r.Generation, r.GrantGeneration, r.ReceivedAt
				state.Points[source.ID] = point
				// Rotate the first producer on the next segment even when
				// this busy producer uses the entire available budget.
				state.NextSource = sources[(indexInScope+1)%len(sources)].ID
				applied++
				size += r.BatchBytes
				observations += r.Observations
			}
		}
		if applied == 0 {
			return errUnchanged
		}
		if err := checkpointIndex(index).Put("asset", "state", *state); err != nil {
			return err
		}
		if err := markCheckpointWrite(tx); err != nil {
			return err
		}
		if err := markCorrelationWrite(tx); err != nil {
			return err
		}
		return s.verifyAssetPage(ctx, m, page)
	})
}

func (s *Store) verifyAssetPage(ctx context.Context, m *manifest, page AssetPage) error {
	end, err := s.now()
	if err != nil {
		return err
	}
	if m.visible(end) != page.Generation {
		return ErrAssetViewChanged
	}
	return ctx.Err()
}

// AssetPage advances at most one bounded section of outstanding authorized
// evidence, and returns a scoped page after that index is complete. No
// previously indexed asset is disclosed for an inactive or interrupted source.
func (s *Store) AssetPage(ctx context.Context, scope ingest.Scope, query AssetQuery) (AssetPage, error) {
	if query.Limit < 0 || query.Limit > MaxAssetPageLimit ||
		query.AfterID != "" && (!evidence.IsHash(query.AfterID) || query.Generation == 0 || query.At.IsZero() || query.KnownAt.IsZero()) {
		return AssetPage{}, ErrAssetQuery
	}
	if query.Limit == 0 {
		query.Limit = 50
	}
	return s.assetView(ctx, scope, query, nil)
}

func (s *Store) assetView(ctx context.Context, scope ingest.Scope, query AssetQuery, exact []assetgraph.RelationEndpoint) (AssetPage, error) {
	validate := func(policy ingest.Policy) bool {
		return exact == nil || validExactAssetReferences(policy, scope, exact)
	}
	return s.readAssetView(ctx, scope, query, validate, func(index assetIndex, policy ingest.Policy, page *AssetPage) error {
		if !page.IndexReady {
			return nil
		}
		if exact != nil {
			return index.readExact(ctx, policy, exact, page)
		}
		return index.readPage(ctx, policy, query, page)
	})
}

// All asset readers use the same authorized index transaction, cutoffs,
// catch-up budget, and visibility recheck.
func (s *Store) readAssetView(ctx context.Context, scope ingest.Scope, query AssetQuery, validate func(ingest.Policy) bool,
	project func(assetIndex, ingest.Policy, *AssetPage) error) (AssetPage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return AssetPage{}, err
	}
	at, err := s.now()
	if err != nil {
		return AssetPage{}, publicError(err)
	}
	policy, err := (selection{scopes: []ingest.Scope{scope}}).policy(s.reg.policy)
	if err != nil {
		return AssetPage{}, publicError(err)
	}
	if !validate(policy) {
		return AssetPage{}, ErrAssetQuery
	}
	page := AssetPage{Schema: AssetPageSchema, Scope: scope, CapturedAt: at, At: query.At.UTC(), KnownAt: query.KnownAt.UTC(), Assets: []assetgraph.Asset{},
		ClassificationRuleDigest: assetgraph.ClassificationRuleDigest()}
	if page.At.IsZero() {
		page.At = at
	}
	if page.KnownAt.IsZero() {
		page.KnownAt = at
	}
	if page.At.After(at) || page.KnownAt.After(at) {
		return AssetPage{}, ErrAssetQuery
	}
	var m *manifest
	var state assetState
	read := func(tx *bolt.Tx) error {
		var err error
		m, err = s.loadManifest(tx, s.reg, at)
		if err != nil {
			return err
		}
		page.Generation = m.visible(at)
		if query.Generation != 0 && query.Generation != page.Generation {
			return ErrAssetViewChanged
		}
		index, err := openAssetIndex(tx, m, scope)
		if err != nil {
			return err
		}
		state, err = index.load()
		if err != nil {
			return err
		}
		if err := assetCoverage(m, policy, state, &page); err != nil {
			return err
		}
		if err := project(index, policy, &page); err != nil {
			return err
		}
		return s.verifyAssetPage(ctx, m, page)
	}
	if err := s.db.View(read); err != nil {
		return AssetPage{}, publicError(err)
	}
	if !page.IndexReady {
		if err := s.advanceAssets(ctx, m, policy, &state, page); err != nil && !errors.Is(err, errUnchanged) {
			return AssetPage{}, publicError(err)
		}
		if err := s.db.View(read); err != nil {
			return AssetPage{}, publicError(err)
		}
	}
	return page, nil
}
