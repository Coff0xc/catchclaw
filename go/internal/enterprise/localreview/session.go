package localreview

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/sourceview"
)

type Rejection struct {
	SourceID   string    `json:"source_id"`
	ReceivedAt time.Time `json:"received_at,omitzero"`
	Reason     string    `json:"reason_code"`
}

type Receipt struct {
	SourceID    string    `json:"source_id"`
	SourceRun   string    `json:"source_run_ref"`
	InputDigest string    `json:"input_digest"`
	ReceivedAt  time.Time `json:"received_at"`
}

type acceptedCapture struct {
	batch      ingest.Batch
	receivedAt time.Time
}

type Session struct {
	registration Registration
	policy       ingest.Policy
	now          time.Time
	accepted     []acceptedCapture
	Rejected     []Rejection
}

// Prepare checks producer permissions prior to normalizing each local capture.
// Rejected data never becomes part of a source snapshot.
func Prepare(profile Profile, registration Registration, captures []Capture, now time.Time) (Session, error) {
	s := Session{registration: registration, policy: registration.Policy(profile.Purpose), now: now, Rejected: []Rejection{}}
	if !registration.active(now) {
		return Session{}, fmt.Errorf("active local review registration required")
	}
	registered := map[string]SourceGrant{}
	for _, source := range registration.Sources {
		registered[source.ID] = source
	}
	totalRecords := 0
	for _, capture := range captures {
		source, exists := registered[capture.SourceID]
		if !exists {
			if !ingest.EvidenceReference(capture.SourceID) {
				return Session{}, fmt.Errorf("invalid capture source identity")
			}
			s.reject(capture, "source_denied")
			continue
		}
		if !source.active(now) || !source.active(capture.ReceivedAt) || capture.ReceivedAt.After(now) {
			s.reject(capture, "source_authorization_inactive")
			continue
		}
		route, err := profile.Authorize(s.policy, capture.SourceID, registration.Region)
		if err != nil {
			s.reject(capture, errorCode(err))
			continue
		}
		batch, err := profile.Normalize(route, capture.Document, capture.ReceivedAt)
		if err != nil {
			s.reject(capture, errorCode(err))
			continue
		}
		if batch.Run.StartedAt == nil || batch.Run.EndedAt == nil ||
			!source.covers(*batch.Run.StartedAt, *batch.Run.EndedAt) || !registration.covers(*batch.Run.StartedAt, capture.ReceivedAt) {
			s.reject(capture, "source_collection_outside_authorization")
			continue
		}
		totalRecords += len(batch.Observations)
		if len(batch.Observations) > 4096 || totalRecords > 8192 {
			return Session{}, fmt.Errorf("local review record limit exceeded")
		}
		s.accepted = append(s.accepted, acceptedCapture{batch, capture.ReceivedAt.UTC()})
	}
	return s, nil
}

func (s *Session) reject(c Capture, reason string) {
	s.Rejected = append(s.Rejected, Rejection{c.SourceID, c.ReceivedAt.UTC(), reason})
}

func errorCode(err error) string {
	var failure *ingest.Failure
	if errors.As(err, &failure) {
		return failure.Code
	}
	return "invalid_capture"
}

func (s Session) Policy() ingest.Policy { return s.policy }

type Point struct {
	Batches  []ingest.Batch
	accepted []acceptedCapture
	blocked  map[string]string
}

func (s Session) At(checkpoint Checkpoint) Point {
	point := Point{blocked: map[string]string{}}
	for _, source := range s.registration.Sources {
		if !source.active(s.now) || !source.covers(checkpoint.At, checkpoint.KnownAt) {
			point.blocked[source.ID] = "authorization_inactive"
		}
	}
	for _, rejection := range s.Rejected {
		if rejection.ReceivedAt.IsZero() || rejection.ReceivedAt.After(s.now) || !rejection.ReceivedAt.After(checkpoint.KnownAt) {
			if point.blocked[rejection.SourceID] == "" {
				point.blocked[rejection.SourceID] = "capture_rejected"
			}
		}
	}
	for _, capture := range s.accepted {
		if !capture.receivedAt.After(checkpoint.KnownAt) && point.blocked[capture.batch.Run.SourceID] == "" {
			point.accepted = append(point.accepted, capture)
			point.Batches = append(point.Batches, capture.batch)
		}
	}
	return point
}

func (p Point) ApplyCoverage(coverage *sourceview.Coverage) {
	if state := p.blocked[coverage.SourceID]; state != "" {
		coverage.State = state
	}
}

func (p Point) Receipts(coverage []sourceview.Coverage) []Receipt {
	out := []Receipt{}
	for _, entry := range coverage {
		var selected *acceptedCapture
		for i := range p.accepted {
			capture := &p.accepted[i]
			if entry.SourceRun != "" && capture.batch.Run.SourceID == entry.SourceID && capture.batch.Run.RunID == entry.SourceRun &&
				(selected == nil || capture.receivedAt.Before(selected.receivedAt)) {
				selected = capture
			}
		}
		if selected != nil {
			out = append(out, Receipt{entry.SourceID, entry.SourceRun, selected.batch.Run.InputDigest, selected.receivedAt})
		}
	}
	return out
}

func Independent(operator string, coverage []sourceview.Coverage) bool {
	if !sourceview.Independent(coverage) {
		return false
	}
	for _, entry := range coverage {
		if strings.EqualFold(entry.AuthorityRef, operator) {
			return false
		}
	}
	return true
}
