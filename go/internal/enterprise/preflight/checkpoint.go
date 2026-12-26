package preflight

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/runtimeview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Coverage identifies a gap-free receiver prefix, including receipts older
// than the current business window. It does not assert producer completeness.
type Coverage struct {
	SourceID        string    `json:"source_id"`
	ThroughSequence uint64    `json:"through_sequence"`
	LastReceivedAt  time.Time `json:"last_received_at"`
	CurrentSequence uint64    `json:"current_sequence"`
	PrefixDigest    string    `json:"prefix_digest"`
}

// Point records the receiver position separately from the selected business
// window. A late observation can affect history without becoming current.
type Point struct {
	Coverage
	ReceiptGeneration  uint64
	GrantGeneration    uint64
	EndedAt            time.Time
	Mode, WindowDigest string
	Ambiguous          bool
	Fault              string
}

// Checkpoint is receiver-owned, versioned with its index and never accepted
// as a proposal. It stores no authorization result or available balance.
type Checkpoint struct {
	Points                     map[string]Point
	BrokenCalls, BrokenEffects uint64
	CallsFault, LedgerFault    string
}

// Index reads typed rows by business key within one registered scope.
// Get leaves a zero destination unchanged if absent. Put and the checkpoint
// containing its effects must commit together, or both must be discarded.
type Index interface {
	Get(kind, id string, dest any) error
	Put(kind, id string, value any) error
}

var (
	errCheckpoint    = errors.New("inconsistent preflight checkpoint")
	ErrWitnessBudget = errors.New("preflight witness budget exceeded")
)

// Use the typed wire encoding, preserving integral amounts and nil fields.
func fingerprint(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return evidence.HashBytes(b), nil
}

// Apply consumes a single verified immutable receiver record. The caller
// validates the receiver binding, receipt chain and observation ID uniqueness.
func (c *Checkpoint) Apply(index Index, r runtimeview.ReceivedBatch, generation, grantGeneration uint64, receiptDigest string) error {
	run := r.Batch.Run
	if c.Points == nil {
		c.Points = make(map[string]Point)
	}
	p := c.Points[run.SourceID]
	if r.Sequence == 0 || p.ThroughSequence+1 != r.Sequence || generation <= p.ReceiptGeneration ||
		grantGeneration == 0 || grantGeneration < p.GrantGeneration || r.ReceivedAt.Before(p.LastReceivedAt) || !evidence.IsHash(receiptDigest) {
		return errCheckpoint
	}
	p.SourceID, p.ThroughSequence, p.LastReceivedAt = run.SourceID, r.Sequence, r.ReceivedAt
	p.ReceiptGeneration, p.GrantGeneration = generation, grantGeneration
	p.PrefixDigest = evidence.HashBytes([]byte(p.PrefixDigest + receiptDigest))
	if p.Fault == "" {
		p.Fault = validateWindow(r, run.Format, nil)
	}
	if p.Fault == "" {
		if err := p.observeWindow(r); err != nil {
			return err
		}
		for _, o := range r.Batch.Observations {
			if err := c.record(index, run.Format, r.Sequence, o); err != nil {
				return err
			}
		}
	}
	c.Points[run.SourceID] = p
	return nil
}

// Mirror selectCurrent using a digest of its exact (start, event ID set)
// equality predicate. Live intake already enforces immutable facts per ID.
func (p *Point) observeWindow(r runtimeview.ReceivedBatch) error {
	run := r.Batch.Run
	if run.EndedAt.Before(p.EndedAt) {
		return nil
	}
	ids := make([]string, len(r.Batch.Observations))
	for i, o := range r.Batch.Observations {
		ids[i] = o.ID
	}
	slices.Sort(ids)
	digest, err := fingerprint(struct {
		Start time.Time
		IDs   []string
	}{run.StartedAt.UTC(), ids})
	if err != nil {
		return err
	}
	if run.EndedAt.After(p.EndedAt) {
		p.Ambiguous = false
	} else if run.Mode == "full" && p.Mode == "full" {
		p.Ambiguous = p.Ambiguous || digest != p.WindowDigest
	} else if run.Format != ingest.BehaviorGrantsSchema && run.Format != ingest.ApprovalsSchema {
		p.Ambiguous = true
	}
	p.EndedAt, p.Mode, p.WindowDigest, p.CurrentSequence = run.EndedAt.UTC(), run.Mode, digest, r.Sequence
	return nil
}

// One original and the first incompatible value suffice for a permanent
// contradiction. Equal approvals also retain the latest observation time
// before that contradiction for the strict observation-before-review test.
type witness struct {
	First, Conflict, Latest uint64
	Signature               string
	Observed                time.Time
}

func remember(index Index, kind, id string, seq uint64, value any, observed time.Time) error {
	var w witness
	if err := index.Get(kind, id, &w); err != nil {
		return err
	}
	if w.Conflict != 0 {
		return nil
	}
	sig, err := fingerprint(value)
	if err != nil {
		return err
	}
	switch {
	case w.First == 0:
		w.First, w.Signature, w.Observed = seq, sig, observed
	case w.Signature != sig:
		w.Conflict = seq
	case observed.After(w.Observed):
		w.Observed, w.Latest = observed, seq
	default:
		return nil
	}
	return index.Put(kind, id, w)
}

func (c *Checkpoint) record(index Index, format string, seq uint64, o ingest.Observation) error {
	switch format {
	case ingest.BehaviorTasksSchema:
		var t ingest.BehaviorTask
		if o.Kind != ingest.BehaviorTaskKind || ingest.DecodeDocument(o.Facts, &t) != nil || !t.Valid() {
			return errCheckpoint
		}
		return remember(index, "task", t.TaskID, seq, t, time.Time{})
	case ingest.BehaviorGrantsSchema:
		var g ingest.BehaviorGrant
		if o.Kind != ingest.BehaviorGrantKind || ingest.DecodeDocument(o.Facts, &g) != nil || !g.Valid() {
			return errCheckpoint
		}
		if g.Decision == "revoked" {
			return remember(index, "revoked", g.AuthorizationID, seq, g.TaskID, time.Time{})
		}
		slices.Sort(g.Fields)
		return remember(index, "grant", g.AuthorizationID, seq, struct {
			Grant ingest.BehaviorGrant
			At    time.Time
		}{g, o.ObservedAt.UTC()}, time.Time{})
	case ingest.ApprovalsSchema:
		var a ingest.ApprovalEvent
		if o.Kind != ingest.ApprovalKind || ingest.DecodeDocument(o.Facts, &a) != nil {
			return errCheckpoint
		}
		return remember(index, "approval", a.CorrelationID, seq, a, o.ObservedAt.UTC())
	case ingest.BehaviorInvocationsSchema:
		if c.CallsFault == "" {
			return c.call(index, o)
		}
	case ingest.BehaviorLedgerSchema:
		if c.LedgerFault == "" {
			return c.effect(index, o)
		}
	}
	return nil
}

// Evaluate checks the exact registered heads then reloads the current windows
// and bounded historical witnesses. It never sets Complete on a partial view.
func (c *Checkpoint) Evaluate(index Index, heads runtimeview.Snapshot, policy ingest.Policy, req Request, maxAge time.Duration, expiresAt time.Time, read func(string, uint64) (runtimeview.ReceivedBatch, error)) (Decision, error) {
	if heads.Complete || len(heads.Batches) != 0 {
		return Decision{}, errCheckpoint
	}
	p := projection{state: c, index: index, read: read}
	d := evaluate(heads, policy, req, heads.CapturedAt, maxAge, expiresAt, &p)
	if p.err != nil {
		return Decision{}, p.err
	}
	return d, nil
}

type projection struct {
	state    *Checkpoint
	index    Index
	read     func(string, uint64) (runtimeview.ReceivedBatch, error)
	err      error
	counts   totals
	seen     bool
	coverage []Coverage
}

func (p *projection) selectReceipts(a *assessment, heads runtimeview.Snapshot, formats []string) string {
	for _, format := range formats {
		id := a.sources[format].registration.ID
		point := p.state.Points[id]
		head, ok := heads.Source(id)
		if !ok || point.ThroughSequence != head.LastSequence {
			return "checkpoint_pending"
		}
		if point.SourceID != id || !point.LastReceivedAt.Equal(head.LastReceivedAt) || !evidence.IsHash(point.PrefixDigest) {
			p.err = errCheckpoint
			return "invalid_snapshot"
		}
		p.coverage = append(p.coverage, point.Coverage)
	}
	for _, format := range formats {
		s := a.sources[format]
		point := p.state.Points[s.registration.ID]
		if point.Fault != "" {
			continue
		}
		err := p.loadSource(a.request, s, point)
		if errors.Is(err, ErrWitnessBudget) {
			return "witness_budget_exceeded"
		}
		if err != nil {
			p.err = err
			return "invalid_snapshot"
		}
	}
	p.err = p.index.Get("seen", a.request.RequestID, &p.seen)
	if p.err == nil {
		p.err = p.index.Get("count", linkID(a.request.AuthorizationID), &p.counts)
	}
	if p.err != nil {
		return "invalid_snapshot"
	}
	return ""
}

func (p *projection) loadSource(r Request, s *source, point Point) error {
	seqs := []uint64{point.CurrentSequence}
	type key struct{ kind, id string }
	var keys []key
	switch s.registration.Schema {
	case ingest.BehaviorTasksSchema:
		keys = []key{{"task", r.TaskID}}
	case ingest.BehaviorGrantsSchema:
		keys = []key{{"grant", r.AuthorizationID}, {"revoked", r.AuthorizationID}}
	case ingest.ApprovalsSchema:
		keys = []key{{"approval", r.RequestID}}
	}
	for _, k := range keys {
		var w witness
		if err := p.index.Get(k.kind, k.id, &w); err != nil {
			return err
		}
		for _, n := range []uint64{w.First, w.Conflict, w.Latest} {
			if n != 0 {
				seqs = append(seqs, n)
			}
		}
	}
	slices.Sort(seqs)
	for _, seq := range slices.Compact(seqs) {
		if seq == 0 || seq > point.ThroughSequence {
			return errCheckpoint
		}
		rb, err := p.read(point.SourceID, seq)
		if err != nil {
			return err
		}
		run := rb.Batch.Run
		if rb.Sequence != seq || run.SourceID != point.SourceID || run.Format != s.registration.Schema || run.Scope != r.Scope ||
			run.EndedAt == nil || run.EndedAt.After(point.EndedAt) || seq == point.CurrentSequence && (!run.EndedAt.Equal(point.EndedAt) || run.Mode != point.Mode) {
			return errCheckpoint
		}
		if seq == point.CurrentSequence {
			s.current = rb.Batch
		}
		s.receipts = append(s.receipts, rb)
	}
	return nil
}

// Re-running window selection on a sparse set could compare two full
// revisions that were separated by a delta. Only the whole prefix can
// decide ambiguities, even when all selected receipts share a cutoff.
func (p *projection) window(s *source) string {
	point := p.state.Points[s.registration.ID]
	if point.Fault != "" {
		return point.Fault
	}
	return s.checkWindow(point.Ambiguous)
}
