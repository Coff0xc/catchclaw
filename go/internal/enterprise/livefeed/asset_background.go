package livefeed

import (
	"context"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	bolt "go.etcd.io/bbolt"
)

// AssetIndexProgress reports scoped receipt positions, without source or asset
// identities. AppliedBatches belongs only to the current advancement attempt.
// Inactive source positions do not contribute to any reported batch count.
type AssetIndexProgress struct {
	Scope                    ingest.Scope `json:"scope"`
	CapturedAt               time.Time    `json:"captured_at"`
	ClassificationRuleDigest string       `json:"classification_rule_digest"`
	PendingBatches           uint64       `json:"pending_batches"`
	ThroughBatches           uint64       `json:"through_batches"`
	AppliedBatches           uint64       `json:"applied_batches"`
	RelevantSources          int          `json:"relevant_sources"`
	BlockedSources           int          `json:"blocked_sources"`
	OldestActiveReceiptAt    *time.Time   `json:"oldest_active_receipt_at,omitempty"`
	IndexReady               bool         `json:"index_ready"`
	Complete                 bool         `json:"complete"`
}

func assetProgressPage(tx *bolt.Tx, m *manifest, policy ingest.Policy, scope ingest.Scope, at time.Time) (AssetPage, assetState, error) {
	page := AssetPage{Scope: scope, Generation: m.visible(at), CapturedAt: at, At: at, KnownAt: at,
		ClassificationRuleDigest: assetgraph.ClassificationRuleDigest()}
	index, err := openAssetIndex(tx, m, scope)
	if err != nil {
		return page, assetState{}, err
	}
	state, err := index.load()
	if err != nil {
		return page, assetState{}, err
	}
	if err := assetCoverage(m, policy, state, &page); err != nil {
		return page, assetState{}, err
	}
	return page, state, nil
}

func assetProgress(page AssetPage) AssetIndexProgress {
	progress := AssetIndexProgress{Scope: page.Scope, CapturedAt: page.CapturedAt,
		ClassificationRuleDigest: page.ClassificationRuleDigest, PendingBatches: page.PendingBatches,
		RelevantSources: len(page.Sources), IndexReady: page.IndexReady, Complete: page.Complete}
	for _, source := range page.Sources {
		if source.Active {
			progress.ThroughBatches += source.IndexedThrough
		}
		if !source.Active || source.Gap || source.LastSequence == 0 {
			progress.BlockedSources++
			continue
		}
		if progress.OldestActiveReceiptAt == nil || source.LastReceivedAt.Before(*progress.OldestActiveReceiptAt) {
			receipt := source.LastReceivedAt
			progress.OldestActiveReceiptAt = &receipt
		}
	}
	return progress
}

// AssetIndexProgress reads only registered scope positions and current grant
// coverage. It performs no index writes and does not materialize asset rows.
func (s *Store) AssetIndexProgress(ctx context.Context, scopes []ingest.Scope) ([]AssetIndexProgress, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	at, err := s.now()
	if err != nil {
		return nil, publicError(err)
	}
	selected, err := (selection{scopes: scopes}).policy(s.reg.policy)
	if err != nil {
		return nil, publicError(err)
	}
	result := make([]AssetIndexProgress, 0, len(scopes))
	err = s.db.View(func(tx *bolt.Tx) error {
		m, err := s.loadManifest(tx, s.reg, at)
		if err != nil {
			return err
		}
		for _, scope := range scopes {
			if err := ctx.Err(); err != nil {
				return err
			}
			policy, err := (selection{scopes: []ingest.Scope{scope}}).policy(selected)
			if err != nil {
				return err
			}
			page, _, err := assetProgressPage(tx, m, policy, scope, at)
			if err != nil {
				return err
			}
			result = append(result, assetProgress(page))
		}
		return s.verifyAssetProgress(ctx, m, selected, at)
	})
	if err != nil {
		return nil, publicError(err)
	}
	return result, nil
}

func (s *Store) verifyAssetProgress(ctx context.Context, m *manifest, policy ingest.Policy, at time.Time) error {
	end, err := s.now()
	if err != nil {
		return err
	}
	for _, source := range policy.Sources {
		if inventorySource(source) && m.Sources[source.ID].active(at) != m.Sources[source.ID].active(end) {
			return ErrAssetViewChanged
		}
	}
	return ctx.Err()
}

// AdvanceAssetIndex commits at most one bounded section of already accepted
// inventory receipts. It shares the exact transaction and checkpoint with
// AssetPage, so a concurrent query or restarted service resumes the same
// positions. No query, external collection or asset disclosure is performed.
func (s *Store) AdvanceAssetIndex(ctx context.Context, scope ingest.Scope) (AssetIndexProgress, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return AssetIndexProgress{}, err
	}
	at, err := s.now()
	if err != nil {
		return AssetIndexProgress{}, publicError(err)
	}
	policy, err := (selection{scopes: []ingest.Scope{scope}}).policy(s.reg.policy)
	if err != nil {
		return AssetIndexProgress{}, publicError(err)
	}
	var m *manifest
	var page AssetPage
	var state assetState
	err = s.db.View(func(tx *bolt.Tx) error {
		var err error
		m, err = s.loadManifest(tx, s.reg, at)
		if err != nil {
			return err
		}
		page, state, err = assetProgressPage(tx, m, policy, scope, at)
		if err != nil {
			return err
		}
		return s.verifyAssetProgress(ctx, m, policy, at)
	})
	if err != nil {
		return AssetIndexProgress{}, publicError(err)
	}
	pending := page.PendingBatches
	if pending != 0 {
		if err := s.advanceAssets(ctx, m, policy, &state, page); err != nil {
			return AssetIndexProgress{}, publicError(err)
		}
		if err := assetCoverage(m, policy, state, &page); err != nil {
			return AssetIndexProgress{}, publicError(err)
		}
		if page.PendingBatches >= pending {
			return AssetIndexProgress{}, errCorrupt
		}
	}
	if err := s.verifyAssetProgress(ctx, m, policy, at); err != nil {
		return AssetIndexProgress{}, publicError(err)
	}
	progress := assetProgress(page)
	progress.AppliedBatches = pending - page.PendingBatches
	return progress, nil
}
