package runtimeconnector

import (
	"bytes"
	"errors"
	"time"
)

const errCatalogRegistrationChanged reason = "asset_catalog_registration_changed"

// spoolProjection adapts the two approved local export contracts to the
// shared delivery cursor without changing either projection's output.
type spoolProjection struct {
	convert func([]byte, time.Time) ([]byte, error)
	active  func(time.Time) bool
}

func (c deliveryConfig) projector(registration []byte, now time.Time) (spoolProjection, error) {
	if c.Schema == AssetSpoolSchema {
		catalog, err := OpenAssetCatalog(c.policy, registration, now)
		if err != nil {
			return spoolProjection{}, err
		}
		r := catalog.registration
		if r.Source.ID != c.SourceID || r.Format != c.CatalogFormat || r.TargetRef != c.TargetRef || r.Namespace != c.Namespace {
			return spoolProjection{}, errCatalogScope
		}
		return spoolProjection{active: r.active, convert: func(raw []byte, at time.Time) ([]byte, error) {
			result, err := catalog.Convert(raw, at)
			return result.Data, err
		}}, nil
	}
	connector, err := Open(c.policy, registration, now)
	if err != nil {
		return spoolProjection{}, err
	}
	if connector.registration.Source.ID != c.SourceID {
		return spoolProjection{}, errDenied
	}
	return spoolProjection{active: connector.registration.active, convert: func(raw []byte, at time.Time) ([]byte, error) {
		result, err := connector.Convert(raw, at)
		return result.Data, err
	}}, nil
}

// Recheck the operator-controlled asset authorization immediately before a
// send. An in-flight change holds the sealed projection for the next poll;
// the receiver independently enforces its current producer grant as well.
func (s *Spool) recheckCatalog(config deliveryConfig, name string, registration []byte) error {
	current, err := readDelivery(s.root)
	if err != nil {
		return err
	}
	if current.binding != config.binding || current.Generation != config.Generation || current.TokenFile != config.TokenFile {
		return errCatalogRegistrationChanged
	}
	manifest, err := spoolRead(s.registrations, name, MaxDocumentBytes, false)
	if errors.Is(err, errSpoolMissing) {
		return errCatalogRegistrationChanged
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(manifest, registration) {
		return errCatalogRegistrationChanged
	}
	return nil
}

// CatalogSpoolHealth reports durable acknowledged progress. Missing/pending
// sequence and current reason remain on SpoolProgress; no backlog is guessed
// from files beyond the next authorized pair.
type CatalogSpoolHealth struct {
	CatalogFormat    string    `json:"catalog_format"`
	ConfirmedBatches uint64    `json:"confirmed_batches"`
	LastConfirmedAt  time.Time `json:"last_confirmed_at,omitzero"`
}
