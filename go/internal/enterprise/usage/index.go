package usage

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/delegation"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// A slot represents one natural identity, not one file row. Conflicting
// payloads never resolve by export order or a newer delivery timestamp.
type slot[T comparable] struct {
	value T
	known time.Time
	refs  []string
	seen  map[T]bool
}

func (s *slot[T]) issue(role string) string {
	if s == nil {
		return role + "_missing"
	}
	if len(s.seen) != 1 {
		return role + "_conflict"
	}
	return ""
}

type projection struct {
	in          *Input
	report      Report
	roles       map[string]Source
	expected    map[string]Attempt
	reserved    map[string]bool
	claims      map[string]string
	records     map[string]time.Time
	calls       map[string]*slot[Call]
	meters      map[string]*slot[Meter]
	bills       map[string]*slot[Bill]
	estimates   map[string]*slot[Bill]
	incidents   map[string]*slot[Incident]
	isolations  map[string]*slot[Incident]
	recoveries  map[string]*slot[Recovery]
	affected    map[string][]Call
	incidentIDs map[string]bool
}

func newProjection(in *Input) *projection {
	return &projection{
		in: in,
		report: Report{Schema: ReportSchema, Mode: in.Mode, Scope: in.Scope, At: in.At, KnownAt: in.KnownAt,
			WindowStart: in.WindowStart, WindowEnd: in.WindowEnd, Currency: in.Currency, Sources: []Source{},
			Availability: Availability{AffectedTasks: []string{}, Events: []IncidentResult{}}},
		roles: map[string]Source{}, expected: map[string]Attempt{}, reserved: map[string]bool{},
		claims: map[string]string{}, records: map[string]time.Time{},
		calls: map[string]*slot[Call]{}, meters: map[string]*slot[Meter]{},
		bills: map[string]*slot[Bill]{}, estimates: map[string]*slot[Bill]{},
		incidents: map[string]*slot[Incident]{}, recoveries: map[string]*slot[Recovery]{},
		isolations: map[string]*slot[Incident]{},
		affected:   map[string][]Call{}, incidentIDs: map[string]bool{},
	}
}

func unique(v []string) []string {
	slices.Sort(v)
	return slices.Compact(v)
}

func (p *projection) complete(role string) bool {
	s := p.roles[role]
	return s.Complete && !s.KnownAt.After(p.in.KnownAt)
}

func (p *projection) expectedAttempt(a Attempt) bool {
	return a.AttemptID != "" && p.expected[a.AttemptID] == a
}

// Even invisible rows must pass structural validation. They cannot affect
// conflict decisions, counts, receipt addresses or the frozen observation set.
func (p *projection) visible(e delegation.Event, role string) (bool, error) {
	s := p.roles[role]
	if !refs(e.EvidenceRef, e.SourceID) || s.ID != e.SourceID || !stamp(e.At, e.KnownAt) ||
		e.At.Before(p.in.WindowStart) || e.KnownAt.Before(e.At) || e.At.After(p.in.At) ||
		role != "recovery" && !e.At.Before(p.in.WindowEnd) {
		return false, errors.New("invalid observation source, effective interval or receipt time")
	}
	return !s.KnownAt.After(p.in.KnownAt) && !e.KnownAt.After(p.in.KnownAt), nil
}

// The caller passes a private row copy. KnownAt is delivery metadata and
// EvidenceRef is provenance, neither changes the business equality key.
func record[T comparable](p *projection, table map[string]*slot[T], role, key string, row *T, event *delegation.Event) error {
	e := *event
	if visible, err := p.visible(e, role); err != nil || !visible {
		return err
	}
	identity := role + "/" + key
	if old := p.claims[e.EvidenceRef]; p.reserved[e.EvidenceRef] || old != "" && old != identity {
		return errors.New("an evidence reference cannot attest independent identities")
	}
	p.claims[e.EvidenceRef] = identity
	event.KnownAt = time.Time{}
	raw, err := json.Marshal(row)
	if err != nil {
		return errors.New("invalid observation")
	}
	id := evidence.HashBytes(raw)
	if before, ok := p.records[id]; !ok || e.KnownAt.Before(before) {
		p.records[id] = e.KnownAt
	}
	event.EvidenceRef = ""
	s := table[key]
	if s == nil {
		s = &slot[T]{value: *row, known: e.KnownAt, seen: map[T]bool{}}
		table[key] = s
	}
	if e.KnownAt.Before(s.known) {
		s.known = e.KnownAt
	}
	s.refs = append(s.refs, e.EvidenceRef)
	if s.seen[*row] {
		p.report.Summary.Duplicates++
		return nil
	}
	s.seen[*row] = true
	if len(s.seen) == 2 {
		p.report.Summary.Conflicts++
	}
	return nil
}

func (p *projection) index() error {
	for _, v := range p.in.Calls {
		if !p.expectedAttempt(v.Attempt) || (v.Operation != "chat" && v.Operation != "embeddings") ||
			!slices.Contains([]string{"success", "failed", "timeout", "overloaded"}, v.Outcome) ||
			v.RetryOf != "" && !refs(v.RetryOf) || v.IncidentID != "" && (!refs(v.IncidentID) || v.Outcome == "success") {
			return errors.New("expected a terminal model call for a declared attempt")
		}
		if err := record(p, p.calls, "runtime", v.AttemptID, &v, &v.Event); err != nil {
			return err
		}
	}
	for _, v := range p.in.Meters {
		if !p.expectedAttempt(v.Attempt) || !refs(v.Unit) || v.InputTokens < 0 || v.OutputTokens < 0 || v.ComputeMS < 0 ||
			v.InputTokens > maxQuantity || v.OutputTokens > maxQuantity || v.ComputeMS > maxQuantity {
			return errors.New("expected bounded nonnegative integer metering for a declared attempt")
		}
		if err := record(p, p.meters, "meter", v.AttemptID, &v, &v.Event); err != nil {
			return err
		}
	}
	lines := map[string]string{}
	for _, v := range p.in.Bills {
		if !p.expectedAttempt(v.Attempt) || !refs(v.LineID, v.Unit) || !currency(v.Currency) ||
			v.AmountMicros < 0 || v.AmountMicros > maxAmount || v.State != "settled" && v.State != "estimate" {
			return errors.New("invalid charge identity, currency, state or micro-unit amount")
		}
		if visible, err := p.visible(v.Event, "billing"); err != nil || !visible {
			if err != nil {
				return err
			}
			continue
		}
		if existing := lines[v.LineID]; existing != "" && existing != v.AttemptID {
			return errors.New("a billing line cannot be allocated across attempts")
		}
		lines[v.LineID] = v.AttemptID
		table := p.bills
		if v.State == "estimate" {
			table = p.estimates
		}
		if err := record(p, table, "billing", v.AttemptID, &v, &v.Event); err != nil {
			return err
		}
	}
	for _, v := range p.in.Incidents {
		if !refs(v.IncidentID) {
			return errors.New("missing outage identity")
		}
		if err := record(p, p.incidents, "outage", v.IncidentID, &v, &v.Event); err != nil {
			return err
		}
	}
	for _, v := range p.in.Isolations {
		if !refs(v.IncidentID) {
			return errors.New("missing isolation identity")
		}
		if err := record(p, p.isolations, "isolation", v.IncidentID, &v, &v.Event); err != nil {
			return err
		}
	}
	for _, v := range p.in.Recoveries {
		if !refs(v.IncidentID) || v.Outcome != "healthy" && v.Outcome != "unhealthy" {
			return errors.New("invalid independent recovery observation")
		}
		if err := record(p, p.recoveries, "recovery", v.IncidentID, &v, &v.Event); err != nil {
			return err
		}
	}
	for id := range p.incidents {
		p.incidentIDs[id] = true
	}
	for id := range p.isolations {
		p.incidentIDs[id] = true
	}
	for id := range p.recoveries {
		p.incidentIDs[id] = true
	}
	return nil
}
