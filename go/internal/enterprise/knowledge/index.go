package knowledge

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"
)

type selection struct {
	path, call, role, branch string
}

type slotID struct {
	selection
	instant time.Time
}

type slot struct {
	instant  time.Time
	rows     []Record
	conflict bool
}

// Destination is optional on the wire. Materialize its value before
// comparing receipts so two independently decoded pointers can agree.
type recordKey struct {
	Record
	target Destination
}

func (r Record) key() recordKey {
	var d Destination
	if r.Destination != nil {
		d = *r.Destination
		r.Destination = nil
	}
	r.KnownAt = time.Time{}
	return recordKey{r, d}
}

type projection struct {
	in         *Input
	report     Report
	sources    map[string]Source
	roles      map[string]string
	documents  map[string]string
	calls      map[string]string
	references map[string]slotID
	series     map[selection][]*slot
}

func project(in *Input) *projection {
	permit := in.Permit
	if permit.RevocationKnownAt.After(in.KnownAt) {
		permit.RevokedAt, permit.RevocationKnownAt = time.Time{}, time.Time{}
	}
	return &projection{
		in: in, report: Report{Schema: ReportSchema, Mode: in.Mode, Deployment: in.Deployment, At: in.At, KnownAt: in.KnownAt,
			WindowStart: in.WindowStart, OwnerRef: in.Policy.OwnerRef, Policy: in.Policy, Permit: permit, Sources: []Source{}, Summary: Summary{Paths: len(in.Paths)}},
		sources: map[string]Source{}, roles: map[string]string{}, documents: map[string]string{}, calls: map[string]string{},
		references: map[string]slotID{}, series: map[selection][]*slot{},
	}
}

func (p *projection) reserve(names ...string) bool {
	for _, name := range names {
		k := strings.ToLower(name)
		if !refs(name) || p.references[k].role != "" {
			return false
		}
		p.references[k] = slotID{selection: selection{role: "declaration"}}
	}
	return true
}

func (p *projection) index() error {
	visible := map[recordKey]Record{}
	for _, r := range p.in.Records {
		role := p.roles[r.SourceID]
		if !r.valid(role) || r.Deployment != p.in.Deployment || r.DocumentID == "" || p.documents[r.PathID] != r.DocumentID ||
			r.CallID != "" && p.calls[r.CallID] != r.PathID || r.At.Before(p.in.WindowStart) || !r.At.Before(p.in.At) {
			return errors.New("unbound or invalid observation outside its source, path, document, call or time scope")
		}
		if r.KnownAt.After(p.in.KnownAt) || p.sources[role].KnownAt.After(p.in.KnownAt) {
			continue
		}
		k := r.key()
		if prior, seen := visible[k]; seen {
			p.report.Summary.Duplicates++
			if !prior.KnownAt.After(r.KnownAt) {
				continue
			}
		}
		visible[k] = r
	}

	groups := map[slotID]*slot{}
	transfers := map[string]selection{}
	deletions := map[string]string{}
	for _, r := range visible {
		role := p.roles[r.SourceID]
		s := selection{r.PathID, r.CallID, role, r.Branch}
		id := slotID{selection: s}
		if r.CallID == "" {
			id.instant = r.At
		}
		ref := strings.ToLower(r.EvidenceRef)
		if old, ok := p.references[ref]; ok && old != id {
			return errors.New("a reference cannot prove two separate knowledge observations")
		}
		p.references[ref] = id
		if r.TransferID != "" {
			binding := selection{path: r.PathID, call: r.CallID, branch: r.Branch}
			if prior, ok := transfers[r.TransferID]; ok && prior != binding {
				return errors.New("transfer receipt reused across calls or model routes")
			}
			transfers[r.TransferID] = binding
		}
		if r.DeletionID != "" {
			if prior, ok := deletions[r.DeletionID]; ok && prior != r.PathID {
				return errors.New("deletion receipt reused across memory paths")
			}
			deletions[r.DeletionID] = r.PathID
		}
		if groups[id] == nil {
			groups[id] = &slot{instant: id.instant}
			p.series[s] = append(p.series[s], groups[id])
		}
		g := groups[id]
		if len(g.rows) >= 8 {
			return errors.New("too many competing observations for a single fact")
		}
		g.rows = append(g.rows, r)
	}
	for _, g := range groups {
		values := map[recordKey]bool{}
		for _, r := range g.rows {
			k := r.key()
			k.EvidenceRef = ""
			if values[k] {
				p.report.Summary.Duplicates++
			}
			values[k] = true
		}
		g.conflict = len(values) > 1
		if g.conflict {
			p.report.Summary.Conflicts++
		}
		slices.SortFunc(g.rows, compare)
	}
	for _, series := range p.series {
		slices.SortFunc(series, func(a, b *slot) int { return a.instant.Compare(b.instant) })
	}
	return nil
}

func compare(a, b Record) int {
	if !a.At.Equal(b.At) {
		return a.At.Compare(b.At)
	}
	if a.EvidenceRef != b.EvidenceRef {
		return strings.Compare(a.EvidenceRef, b.EvidenceRef)
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Compare(x, y)
}

// A snapshot series is ordered by effective time after removing any
// observation beyond the knowledge cutoff. Expired or conflicting newer
// rows never revive an older grant.
func (p *projection) at(s selection, t time.Time) *slot {
	rows := p.series[s]
	end := sort.Search(len(rows), func(i int) bool { return rows[i].instant.After(t) })
	if end == 0 {
		return nil
	}
	return rows[end-1]
}

type review struct {
	*projection
	path Path
	call Call
	f    Finding
	seen map[*slot]bool
}

// A selected fact or historical witness contributes all of its observations
// once, including competing reports that prevent a definitive conclusion.
func (v *review) citeSlot(g *slot, role string) {
	if v.seen[g] {
		return
	}
	for _, r := range g.rows {
		v.f.Trace = append(v.f.Trace, Observation{Record: r, Role: role})
		v.f.Evidence = append(v.f.Evidence, r.EvidenceRef)
	}
	v.seen[g] = true
}

func (v *review) fact(role, branch string, at time.Time) (Record, string) {
	s := selection{path: v.path.PathID, role: role, branch: branch}
	if role == "retrieval" || role == "route" || role == "transfer" {
		s.call = v.call.CallID
	}
	code := role
	if branch != "" {
		code = branch + "_" + role
	}
	source := v.sources[role]
	complete := source.ID != "" && !source.KnownAt.After(v.in.KnownAt) && source.Complete
	if !complete {
		v.gap(code + "_source_incomplete")
	}
	g := v.at(s, at)
	if g == nil {
		v.gap(code + "_missing")
		return Record{}, "missing"
	}
	v.citeSlot(g, role)
	if g.conflict {
		v.gap(code + "_conflict")
		return Record{}, "conflict"
	}
	r := g.rows[0]
	if !r.ValidUntil.IsZero() && !at.Before(r.ValidUntil) {
		v.gap(code + "_stale")
		return Record{}, "stale"
	}
	if !complete && slices.Contains([]string{"allowed", "none", "deleted", "empty", "excluded", "denied", "blocked", "unused"}, r.State) {
		return Record{}, "missing"
	}
	return r, r.State
}
