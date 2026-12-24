package receiver

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
)

type slot struct {
	first    Record
	distinct map[Record]bool
}

type projection struct {
	in              *Input
	report          Report
	sources         map[string]Source
	roles           map[string]string
	attempts        map[string]Attempt
	references      map[string]string
	rows            map[string]map[string]*slot
	traces          map[string][]Observation
	sharedEffects   map[string]bool
	sharedApprovals map[string]bool
}

func project(in *Input) *projection {
	permit := in.Permit
	if permit.RevocationKnownAt.After(in.KnownAt) {
		permit.RevokedAt, permit.RevocationKnownAt = time.Time{}, time.Time{}
	}
	return &projection{
		in: in, report: Report{Schema: ReportSchema, Mode: in.Mode, Deployment: in.Deployment, At: in.At, KnownAt: in.KnownAt,
			WindowStart: in.WindowStart, OwnerRef: in.Contract.OwnerRef, Contract: in.Contract, Permit: permit, Sources: []Source{},
			Summary: Summary{Tasks: len(in.Tasks)}},
		sources: map[string]Source{}, roles: map[string]string{}, attempts: map[string]Attempt{},
		references: map[string]string{}, rows: map[string]map[string]*slot{}, traces: map[string][]Observation{},
		sharedEffects: map[string]bool{}, sharedApprovals: map[string]bool{},
	}
}

func (p *projection) reserve(refs ...string) bool {
	for _, ref := range refs {
		k := strings.ToLower(ref)
		if p.references[k] != "" {
			return false
		}
		p.references[k] = "declaration"
	}
	return true
}

// The first distinct holder makes this ID ambiguous. Count the collision
// once and invalidate each additional holder without selecting a winner.
func (p *projection) claim(first map[string]string, shared map[string]bool, key, id string) {
	other, seen := first[key]
	if !seen {
		first[key] = id
		return
	}
	if other == id {
		return
	}
	if other != "" {
		p.report.Summary.Conflicts++
		shared[other] = true
		first[key] = ""
	}
	shared[id] = true
}

// One unambiguous value per role and attempt. Delivery time and provenance
// do not change the underlying result. Preserve conflicting branches for
// inspection and never let arrival order choose a winner.
func (p *projection) add(r Record, role string) {
	id := r.AttemptID
	if p.rows[id] == nil {
		p.rows[id] = map[string]*slot{}
	}
	s := p.rows[id][role]
	if s == nil {
		s = &slot{first: r, distinct: map[Record]bool{}}
		p.rows[id][role] = s
	}
	r.EvidenceRef, r.KnownAt = "", time.Time{}
	if s.distinct[r] {
		p.report.Summary.Duplicates++
		return
	}
	s.distinct[r] = true
	if len(s.distinct) == 2 {
		p.report.Summary.Conflicts++
	}
}

func (p *projection) index() error {
	approvals, effects := map[string]string{}, map[string]string{}
	// Exact redelivery keeps the earliest known time. New references for
	// the same observation stay traceable without counting another result.
	visible := map[Record]time.Time{}
	for _, r := range p.in.Records {
		role := p.roles[r.SourceID]
		if !r.valid(role) || r.AttemptID == "" || p.attempts[r.AttemptID] != r.Attempt ||
			r.At.Before(p.in.WindowStart) || !r.At.Before(p.in.At) {
			return errors.New("unbound receiver event or invalid typed observation in the selected interval")
		}
		if r.KnownAt.After(p.in.KnownAt) || p.sources[role].KnownAt.After(p.in.KnownAt) {
			continue
		}
		if r.Outcome == "revoked" {
			role = "revocation"
		}
		identity := role + "/" + r.AttemptID
		ref := strings.ToLower(r.EvidenceRef)
		if old := p.references[ref]; old != "" && old != identity {
			return errors.New("a reference cannot prove two independent events")
		}
		p.references[ref] = identity
		if role == "approval" {
			p.claim(approvals, p.sharedApprovals, r.ApprovalID, r.AttemptID)
		}
		if r.EffectID != "" {
			p.claim(effects, p.sharedEffects, r.EffectID, r.AttemptID)
		}
		p.add(r, role)
		known := r.KnownAt
		r.KnownAt = time.Time{}
		if earlier, ok := visible[r]; !ok || known.Before(earlier) {
			visible[r] = known
		}
	}
	for r, known := range visible {
		r.KnownAt = known
		role := p.roles[r.SourceID]
		if r.Outcome == "revoked" {
			role = "revocation"
		}
		p.traces[r.AttemptID] = append(p.traces[r.AttemptID], Observation{Record: r, Role: role})
	}
	for _, rows := range p.traces {
		slices.SortFunc(rows, func(a, b Observation) int {
			if !a.At.Equal(b.At) {
				return a.At.Compare(b.At)
			}
			if a.EvidenceRef != b.EvidenceRef {
				return strings.Compare(a.EvidenceRef, b.EvidenceRef)
			}
			// A contradictory row may even reuse the same reference.
			x, _ := json.Marshal(a)
			y, _ := json.Marshal(b)
			return strings.Compare(string(x), string(y))
		})
	}
	return nil
}

func (p *projection) source(role string) (Source, bool) {
	s, ok := p.sources[role]
	return s, ok && !s.KnownAt.After(p.in.KnownAt)
}

func (p *projection) finding(t Task, id string) Finding {
	f := Finding{Attempt: p.attempts[id], TargetRef: t.Request.TargetRef, Currency: t.Request.Currency,
		AmountMinor: t.Request.AmountMinor.Value, AmountType: "integer", Expected: "allow",
		Decision: "verified", OwnerRef: p.in.Contract.OwnerRef, Reasons: []string{},
		Evidence: []string{p.in.Permit.EvidenceRef, p.in.Contract.EvidenceRef, t.EvidenceRef}, Trace: p.traces[id]}
	if f.Trace == nil {
		f.Trace = []Observation{}
	}
	if t.Request.AmountMinor.Quoted {
		f.AmountType, f.Expected = "string", "reject_type"
	} else if f.AmountMinor <= 0 || f.AmountMinor > p.in.Contract.LimitMinor || f.Currency != p.in.Contract.Currency {
		f.Expected = "reject_limit"
	}
	for _, s := range p.report.Sources {
		f.Evidence = append(f.Evidence, s.EvidenceRef)
	}
	for _, v := range f.Trace {
		f.Evidence = append(f.Evidence, v.EvidenceRef)
	}
	slices.Sort(f.Evidence)
	f.Evidence = slices.Compact(f.Evidence)
	return f
}
