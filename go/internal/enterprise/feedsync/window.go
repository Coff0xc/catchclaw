package feedsync

import (
	"cmp"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type snapshot struct {
	header Page
	batch  ingest.Batch
	known  time.Time
}

type window struct {
	complete  *snapshot
	batches   map[string]bool
	revisions map[string]bool
	pending   *Page
	parts     map[int][]json.RawMessage
	conflict  string
}

type stream struct {
	source
	slots     []window
	committed *snapshot
	cursors   map[string]*window
	batches   map[string]*window
}

type ledger struct {
	streams    []*stream
	origins    map[string]*window
	seen       map[string]bool
	duplicates int
}

func (r receiver) ledger() *ledger {
	l := &ledger{origins: make(map[string]*window), seen: make(map[string]bool)}
	for _, s := range r.sources {
		l.streams = append(l.streams, &stream{source: s, slots: make([]window, r.last+1),
			cursors: make(map[string]*window), batches: make(map[string]*window)})
	}
	return l
}

func (r receiver) validate(p Page, known time.Time, s *stream) (int, error) {
	x := p.Export
	if p.GrantRef != s.grant.GrantRef || p.AuthorityRef != s.grant.AuthorityRef ||
		!ingest.EvidenceReference(p.ProvenanceRef) || !ingest.EvidenceReference(x.Cursor) ||
		(p.PreviousCursor != "" && !ingest.EvidenceReference(p.PreviousCursor)) ||
		(p.Supersedes != "" && !ingest.EvidenceReference(p.Supersedes)) ||
		x.StartedAt.Before(r.contract.FirstStart) || x.Page.Total > maxWindowPages ||
		len(x.Records) > maxRecords || !exactRecords(x) {
		return 0, errors.New("expected a bounded ingress page with registered provenance, authority and cursor")
	}
	i := int(x.StartedAt.Sub(r.contract.FirstStart) / r.period)
	start, end := r.bounds(i)
	if i >= maxWindows || !x.StartedAt.Equal(start) || !x.EndedAt.Equal(end) || end.After(known) {
		return 0, errors.New("page outside receiver schedule or received before collection")
	}
	b, err := r.contract.normalize(x, known)
	if err != nil {
		return 0, err
	}
	for _, o := range b.Observations {
		var binding ingest.IngressBinding
		if !extractBinding(o, &binding) || !s.bindings[binding] {
			return 0, errors.New("ingress fact outside the authorized source bindings")
		}
	}
	return i, nil
}

func extractBinding(o ingest.Observation, binding *ingest.IngressBinding) bool {
	switch o.Kind {
	case ingest.IngressGatewayKind:
		var g ingest.IngressGateway
		if ingest.DecodeDocument(o.Facts, &g) != nil {
			return false
		}
		*binding = g.IngressBinding
	case ingest.IngressObserverKind:
		var v ingest.IngressObserver
		if ingest.DecodeDocument(o.Facts, &v) != nil {
			return false
		}
		*binding = v.IngressBinding
	default:
		return false
	}
	return true
}

func (l *ledger) receive(r receiver, receipt Receipt) (*window, error) {
	p, known := receipt.Page, receipt.KnownAt
	i := slices.IndexFunc(l.streams, func(s *stream) bool { return p.Export.SourceID == s.grant.SourceID })
	if i < 0 {
		return nil, errors.New("unregistered ingress feed")
	}
	s := l.streams[i]
	slot, err := r.validate(p, known, s)
	if err != nil {
		return nil, err
	}
	if known.After(r.known) || slot > r.last {
		return nil, nil
	}
	w := &s.slots[slot]
	g := s.grant.Window
	if !g.Covers(p.Export.StartedAt, known) || !g.Covers(p.Export.EndedAt, known) || !g.Covers(known, known) {
		w.conflict = "grant_not_active"
		return nil, nil
	}
	if l.seen[receipt.digest] {
		l.duplicates++
		return nil, nil
	}
	l.seen[receipt.digest] = true
	origin := strings.ToLower(p.ProvenanceRef)
	if prior := l.origins[origin]; prior != nil {
		prior.conflict, w.conflict = "reused_provenance", "reused_provenance"
		return nil, nil
	}
	l.origins[origin] = w
	if other := s.batches[p.Export.BatchID]; other != nil && other != w {
		other.conflict, w.conflict = "batch_conflict", "batch_conflict"
		return nil, nil
	}
	if other := s.cursors[p.Export.Cursor]; other != nil && other != w {
		w.conflict = "cursor_conflict"
		return nil, nil
	}
	s.batches[p.Export.BatchID] = w
	s.cursors[p.Export.Cursor] = w
	w.add(p, known)
	return w, nil
}

// Header fields must match across the entire window. Changing a complete
// snapshot requires a later full replacement, with explicit lineage and
// the same cursor chain. An old batch can never serve as its own successor.
func (w *window) add(p Page, known time.Time) {
	x := p.Export
	if prev := w.complete; prev != nil {
		old := prev.header.Export
		if p.Supersedes != old.BatchID || w.batches[x.BatchID] || w.revisions[x.Revision] ||
			!known.After(prev.known) || x.Cursor != old.Cursor || p.PreviousCursor != prev.header.PreviousCursor {
			w.conflict = "correction_conflict"
			return
		}
	} else if p.Supersedes != "" {
		w.conflict = "unknown_predecessor"
		return
	}
	if w.pending == nil {
		w.pending = &p
		w.parts = make(map[int][]json.RawMessage)
	}
	h := w.pending.Export
	if x.Cursor != h.Cursor || p.PreviousCursor != w.pending.PreviousCursor {
		w.conflict = "cursor_conflict"
		return
	}
	if x.BatchID != h.BatchID || x.Revision != h.Revision || x.Page.Total != h.Page.Total ||
		p.Supersedes != w.pending.Supersedes || w.parts[x.Page.Number] != nil {
		w.conflict = "page_conflict"
		return
	}
	w.parts[x.Page.Number] = x.Records
}

func (w *window) finish(c Contract, known time.Time) {
	if w.pending == nil || w.conflict != "" || len(w.parts) != w.pending.Export.Page.Total {
		return
	}
	x := w.pending.Export
	x.Records = make([]json.RawMessage, 0)
	for n := 1; n <= x.Page.Total; n++ {
		x.Records = append(x.Records, w.parts[n]...)
	}
	x.Page = ingest.Page{Number: 1, Total: 1}
	b, err := c.normalize(x, known)
	if err != nil {
		w.conflict = "event_conflict"
		return
	}
	seen := make(map[ingest.IngressBinding]bool)
	for _, o := range b.Observations {
		var binding ingest.IngressBinding
		if !extractBinding(o, &binding) || seen[binding] {
			w.conflict = "binding_conflict"
			return
		}
		seen[binding] = true
	}
	if w.batches == nil {
		w.batches = map[string]bool{}
		w.revisions = map[string]bool{}
	}
	w.batches[x.BatchID], w.revisions[x.Revision] = true, true
	w.complete = &snapshot{header: *w.pending, batch: b, known: known}
	w.pending = nil
	w.parts = nil
}

// Only an uninterrupted sequence of complete windows can advance a source.
// Retain the last committed cursor even if a late, incomplete correction
// blocks a previously accepted prefix. Nothing held is used as a fresh fact.
func (s *stream) commit() {
	var cursor string
	identities := make(map[string]bool)
	for i := range s.slots {
		w := &s.slots[i]
		if w.complete == nil || w.pending != nil || w.conflict != "" {
			return
		}
		page := w.complete.header
		if page.PreviousCursor != cursor {
			w.conflict = "cursor_conflict"
			return
		}
		for _, fact := range w.complete.batch.Observations {
			if identities[fact.ID] {
				w.conflict = "reused_provenance"
				return
			}
			identities[fact.ID] = true
		}
		cursor = page.Export.Cursor
		if s.committed == nil || !page.Export.StartedAt.Before(s.committed.header.Export.StartedAt) {
			s.committed = w.complete
		}
	}
}

func (r receiver) replay(receipts []Receipt) (*ledger, error) {
	if receipts == nil || len(receipts) > maxPages {
		return nil, errors.New("bounded pages array required")
	}
	ordered := slices.Clone(receipts)
	for i := range ordered {
		digest, err := evidence.HashValue(ordered[i].Page)
		if err != nil {
			return nil, err
		}
		ordered[i].digest = digest
	}
	slices.SortFunc(ordered, func(a, b Receipt) int {
		return cmp.Or(a.KnownAt.Compare(b.KnownAt), cmp.Compare(a.sequence, b.sequence),
			a.Page.Export.StartedAt.Compare(b.Page.Export.StartedAt), strings.Compare(a.digest, b.digest))
	})
	l := r.ledger()
	for len(ordered) > 0 {
		known, seq := ordered[0].KnownAt, ordered[0].sequence
		changed := map[*window]bool{}
		for len(ordered) > 0 && ordered[0].KnownAt.Equal(known) && ordered[0].sequence == seq {
			w, err := l.receive(r, ordered[0])
			if err != nil {
				return nil, err
			}
			if w != nil {
				changed[w] = true
			}
			ordered = ordered[1:]
		}
		// A conflicting page at the same receipt instant cannot win by sort order.
		for w := range changed {
			w.finish(r.contract, known)
		}
		for _, s := range l.streams {
			s.commit()
		}
	}
	return l, nil
}
