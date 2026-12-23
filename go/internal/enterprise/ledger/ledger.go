// Package ledger stores one atomically published log segment per local assessment.
package ledger

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/verification"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	EventSchema    = "catchclaw.case-event/v1"
	snapshotSchema = "catchclaw.case-ledger/v1"
	maxFileSize    = 32 << 20
)

var ErrStale = errors.New("ledger advanced during assessment; rerun against the latest state")

type CaseEvent struct {
	Schema           string               `json:"schema"`
	TenantID         string               `json:"tenant_id"`
	CaseID           string               `json:"case_id"`
	Seq              uint64               `json:"seq"`
	ExpectedRevision uint64               `json:"expected_revision"`
	ID               string               `json:"event_id"`
	Actor            string               `json:"actor"`
	Reason           string               `json:"reason_code"`
	At               time.Time            `json:"at"`
	BeforeRef        string               `json:"before_ref,omitempty"`
	AfterRef         string               `json:"after_ref"`
	CorrelationID    string               `json:"correlation_id"`
	After            risk.Case            `json:"after"`
	Verification     *verification.Record `json:"verification,omitempty"`
}

type segment struct {
	Scope    risk.Scope  `json:"scope"`
	Number   uint64      `json:"generation"`
	At       time.Time   `json:"at"`
	Previous string      `json:"previous,omitempty"`
	Ref      string      `json:"ref"`
	Events   []CaseEvent `json:"events"`
}

type State struct {
	Schema     string      `json:"schema"`
	Scope      risk.Scope  `json:"scope"`
	Generation uint64      `json:"generation"`
	At         *time.Time  `json:"assessment_at,omitempty"`
	HeadRef    string      `json:"head_ref,omitempty"`
	Cases      []risk.Case `json:"cases"`
}

type Ledger struct {
	root   *os.Root
	scope  risk.Scope
	prefix string
}

func Open(root *os.Root, scope risk.Scope) (*Ledger, error) {
	if root == nil || !scope.Valid() {
		return nil, fmt.Errorf("ledger requires a local directory and full scope")
	}
	id, err := evidence.HashValue(scope)
	if err != nil {
		return nil, err
	}
	return &Ledger{root: root, scope: scope, prefix: "ledger-" + strings.TrimPrefix(id, evidence.HashPrefix) + "-"}, nil
}

// Load rebuilds the scope from finalized event segments. Scratch files and
// derived snapshots do not affect recovery.
func (l *Ledger) Load() (State, error) {
	return l.replay(nil)
}

// History returns full scoped case events alongside the current projection.
func (l *Ledger) History(caseID string) (State, []CaseEvent, error) {
	history := []CaseEvent{}
	state, err := l.replay(func(e CaseEvent) {
		if e.CaseID == caseID {
			history = append(history, e)
		}
	})
	return state, history, err
}

func (l *Ledger) replay(visit func(CaseEvent)) (State, error) {
	state := State{Schema: snapshotSchema, Scope: l.scope, Cases: []risk.Case{}}
	dir, err := l.root.Open(".")
	if err != nil {
		return state, err
	}
	entries, err := dir.ReadDir(-1)
	_ = dir.Close()
	if err != nil {
		return state, err
	}
	prefix := l.prefix + "events-"
	var names []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || !strings.HasSuffix(name, ".json") {
			continue
		}
		if !entry.Type().IsRegular() {
			return state, fmt.Errorf("ledger segment must be a regular file")
		}
		names = append(names, name)
	}
	slices.Sort(names)
	byID := map[string]risk.Case{}
	for _, name := range names {
		if name != l.segmentName(state.Generation+1) {
			return state, fmt.Errorf("noncontiguous ledger generation at %s", name)
		}
		var record segment
		if err := l.read(name, &record); err != nil {
			return state, fmt.Errorf("read sealed segment %s: %w", name, err)
		}
		if err := apply(&state, byID, record); err != nil {
			return state, fmt.Errorf("replay sealed segment %s: %w", name, err)
		}
		if visit != nil {
			for _, event := range record.Events {
				visit(event)
			}
		}
	}
	state.Cases = orderedCases(byID)
	return state, nil
}

// Commit records the assessed cases. The transaction
// publishes all events together. Another writer winning the next generation
// fails this attempt without overwriting any state.
func (l *Ledger) Commit(before State, at time.Time, cases []risk.Case) (State, error) {
	return l.commit(before, at, cases, nil, "")
}

func (l *Ledger) commit(before State, at time.Time, cases []risk.Case, review *verification.Record, reviewer string) (State, error) {
	if before.Scope != l.scope || before.Schema != snapshotSchema || at.IsZero() {
		return before, fmt.Errorf("invalid ledger commit scope or cutoff")
	}
	at = at.UTC()
	if before.At != nil && at.Before(*before.At) {
		return before, fmt.Errorf("assessment cutoff predates the current ledger")
	}
	record := segment{Scope: l.scope, Number: before.Generation + 1, At: at, Previous: before.HeadRef, Events: []CaseEvent{}}
	index := indexCases(before.Cases)
	candidates := indexCases(cases)
	if len(cases) != len(candidates) {
		return before, fmt.Errorf("duplicate case identities")
	}
	for _, prior := range before.Cases {
		if _, exists := candidates[prior.ID]; !exists {
			return before, fmt.Errorf("an assessment cannot drop a recorded case")
		}
	}
	correlation, err := evidence.HashValue(struct {
		Scope  risk.Scope
		Number uint64
		At     time.Time
	}{l.scope, record.Number, at})
	if err != nil {
		return before, err
	}
	for _, c := range orderedCases(candidates) {
		if c.Scope != l.scope || c.Schema != risk.CaseSchema || !evidence.IsHash(c.ID) {
			return before, fmt.Errorf("invalid case for ledger scope")
		}
		prior, exists := index[c.ID]
		if c.Revision != prior.Revision {
			return before, ErrStale
		}
		beforeRef := ""
		if exists {
			beforeRef, err = evidence.HashValue(prior)
			if err != nil {
				return before, err
			}
			candidateRef, err := evidence.HashValue(c)
			if err != nil {
				return before, err
			}
			if beforeRef == candidateRef {
				continue
			}
		}
		c.Revision++
		afterRef, err := evidence.HashValue(c)
		if err != nil {
			return before, err
		}
		actor := "local_assessor"
		var evidenceRecord *verification.Record
		if review != nil && c.ID == review.CaseID {
			evidenceRecord = review
			if reviewer != "" {
				actor = reviewer
			}
		}
		reason, err := transitionReason(prior, c, evidenceRecord, actor)
		if err != nil {
			return before, err
		}
		event := CaseEvent{Schema: EventSchema, TenantID: l.scope.TenantID, CaseID: c.ID, Seq: c.Revision, ExpectedRevision: prior.Revision,
			Actor: actor, Reason: reason, At: at, BeforeRef: beforeRef, AfterRef: afterRef, CorrelationID: correlation, After: c, Verification: evidenceRecord}
		event.ID, err = eventRef(event)
		if err != nil {
			return before, err
		}
		record.Events = append(record.Events, event)
	}
	if len(record.Events) == 0 && before.At != nil && at.Equal(*before.At) {
		return before, l.checkHead(before)
	}
	record.Ref, err = segmentRef(record)
	if err != nil {
		return before, err
	}
	next := before
	if err := apply(&next, index, record); err != nil {
		return before, err
	}
	if err := l.publish(l.segmentName(record.Number), record); err != nil {
		if errors.Is(err, os.ErrExist) {
			return before, ErrStale
		}
		return before, err
	}
	next.Cases = orderedCases(index)
	return next, nil
}

func apply(state *State, index map[string]risk.Case, record segment) error {
	if record.Scope != state.Scope || record.Number != state.Generation+1 || record.Previous != state.HeadRef ||
		record.At.IsZero() || (state.At != nil && record.At.Before(*state.At)) || record.Events == nil {
		return fmt.Errorf("invalid segment scope, sequence or time")
	}
	digest, err := segmentRef(record)
	if err != nil || digest != record.Ref {
		return fmt.Errorf("segment digest mismatch")
	}
	seen := make(map[string]bool, len(record.Events))
	for _, event := range record.Events {
		if seen[event.CaseID] {
			return fmt.Errorf("duplicate case event in one assessment")
		}
		seen[event.CaseID] = true
		prior := index[event.CaseID]
		if err := validateEvent(state.Scope, record.At, prior, event); err != nil {
			return err
		}
		index[event.CaseID] = event.After
	}
	state.At = &record.At
	state.Generation = record.Number
	state.HeadRef = record.Ref
	return nil
}

func validateEvent(scope risk.Scope, at time.Time, prior risk.Case, event CaseEvent) error {
	after := event.After
	if event.Schema != EventSchema || event.TenantID != scope.TenantID || event.CaseID != after.ID ||
		after.Scope != scope || after.Schema != risk.CaseSchema || !evidence.IsHash(after.ID) ||
		event.ExpectedRevision != prior.Revision || event.Seq != prior.Revision+1 || after.Revision != event.Seq ||
		!event.At.Equal(at) || !evidence.IsHash(event.CorrelationID) || (event.Verification != nil && !event.Verification.At.Equal(at)) {
		return fmt.Errorf("case event scope or revision mismatch")
	}
	beforeRef := ""
	reason, err := transitionReason(prior, after, event.Verification, event.Actor)
	if err != nil {
		return err
	}
	if prior.ID != "" {
		var err error
		beforeRef, err = evidence.HashValue(prior)
		if err != nil {
			return err
		}
	}
	afterRef, err := evidence.HashValue(after)
	if err != nil {
		return err
	}
	id, err := eventRef(event)
	if err != nil || event.BeforeRef != beforeRef || event.AfterRef != afterRef || event.ID != id || event.Reason != reason {
		return fmt.Errorf("case event digest or reason mismatch")
	}
	return nil
}

func eventRef(e CaseEvent) (string, error) { e.ID = ""; return evidence.HashValue(e) }
func segmentRef(r segment) (string, error) { r.Ref = ""; return evidence.HashValue(r) }

func indexCases(cases []risk.Case) map[string]risk.Case {
	result := make(map[string]risk.Case, len(cases))
	for _, c := range cases {
		result[c.ID] = c
	}
	return result
}

func orderedCases(byID map[string]risk.Case) []risk.Case {
	result := make([]risk.Case, 0, len(byID))
	for _, c := range byID {
		result = append(result, c)
	}
	slices.SortFunc(result, func(a, b risk.Case) int { return strings.Compare(a.ID, b.ID) })
	return result
}

func (l *Ledger) segmentName(generation uint64) string {
	return fmt.Sprintf("%sevents-%020d.json", l.prefix, generation)
}

// SaveSnapshot publishes a derived view. The event segments remain the source
// for recovery even if snapshot publication is interrupted.
func (l *Ledger) SaveSnapshot(state State) error {
	if state.Scope != l.scope || state.Schema != snapshotSchema || state.Generation == 0 {
		return fmt.Errorf("invalid snapshot scope or revision")
	}
	name := l.prefix + "snapshot-" + strconv.FormatUint(state.Generation, 10) + ".json"
	if err := l.publish(name, state); err != nil {
		if !errors.Is(err, os.ErrExist) {
			return err
		}
		var stored State
		if err := l.read(name, &stored); err != nil {
			return err
		}
		actual, err := evidence.HashValue(stored)
		if err != nil {
			return err
		}
		wanted, err := evidence.HashValue(state)
		if err != nil {
			return err
		}
		if actual != wanted {
			return fmt.Errorf("existing derived snapshot differs from the ledger")
		}
	}
	return nil
}

func (l *Ledger) read(name string, target any) error {
	f, err := l.root.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Size() > maxFileSize {
		return fmt.Errorf("invalid ledger file size or type")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return err
	}
	if len(raw) > maxFileSize {
		return fmt.Errorf("ledger file exceeds the local limit")
	}
	canonical, err := evidence.Canonical(raw)
	if err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(canonical))
	dec.DisallowUnknownFields()
	return dec.Decode(target)
}
