package toolchange

import (
	"bytes"
	"encoding/json"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func ids(values ...string) bool {
	for _, v := range values {
		if len(v) > 64 || !ingest.EvidenceReference(v) {
			return false
		}
	}
	return true
}

func unique(values []string, max int) bool {
	if values == nil || len(values) > max || !ids(values...) {
		return false
	}
	seen := map[string]bool{}
	for _, v := range values {
		if seen[v] {
			return false
		}
		seen[v] = true
	}
	return true
}

func stamps(ts ...time.Time) bool {
	for _, t := range ts {
		if t.IsZero() || t.Location() != time.UTC || t.Nanosecond()%int(time.Millisecond) != 0 {
			return false
		}
	}
	return true
}

func annotation(s string) bool {
	return len(s) <= 384 && strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf) }) < 0
}

func permitValid(p Permit) bool {
	w := p.Window
	return ids(p.AuthorityRef, p.EvidenceRef) && stamps(w.KnownAt, w.ValidFrom, w.ValidUntil) && w.ValidFrom.Before(w.ValidUntil) &&
		(w.RevokedAt.IsZero() && w.RevocationKnownAt.IsZero() ||
			stamps(w.RevokedAt, w.RevocationKnownAt) && !w.RevokedAt.Before(w.ValidFrom) &&
				!w.RevokedAt.After(w.ValidUntil) && !w.RevocationKnownAt.Before(w.RevokedAt))
}

func (s Snapshot) valid(d Deployment, v Input) bool {
	return s.Binding == d.Binding && ids(s.ToolRevision, s.EvidenceRef, s.Tool.Name) &&
		!strings.Contains(s.Tool.Name, ":") && (s.Protocol == CurrentProtocol || s.Protocol == PreviousProtocol) &&
		stamps(s.At, s.KnownAt) && !s.KnownAt.Before(s.At) && !s.At.After(v.At) && !s.KnownAt.After(v.KnownAt) &&
		annotation(s.Tool.Title) && annotation(s.Tool.Description)
}

func (g Graph) valid(d Deployment, v Input) bool {
	if g.Binding != d.Binding || g.BaselineRef != d.Baseline.EvidenceRef || g.CandidateRef != d.Candidate.EvidenceRef ||
		!stamps(g.At, g.KnownAt) || g.At.Before(d.Candidate.At) || g.At.After(v.At) || g.KnownAt.Before(g.At) || g.KnownAt.After(v.KnownAt) ||
		g.ExpectedTasks < 1 || len(g.Tasks) > g.ExpectedTasks || g.ExpectedTasks > MaxTasks ||
		g.Tasks == nil || g.Needs == nil || len(g.Needs) > MaxNeeds {
		return false
	}
	names := map[string]bool{}
	for _, n := range g.Needs {
		if names[n.ID] || !ids(n.ID, n.EvidenceRef) || n.ExpectedEdges < 1 || n.ExpectedEdges > MaxNeeds+4 ||
			!unique(n.DependsOn, n.ExpectedEdges) || !unique(n.ApprovedSources, MaxOffers) {
			return false
		}
		for _, x := range n.DependsOn {
			node, ok := strings.CutPrefix(x, "need.")
			if !part(x) && (!ok || !ids(node)) {
				return false
			}
		}
		names[n.ID] = true
	}
	all := map[string]bool{}
	for _, t := range g.Tasks {
		if !ids(t.ID, t.ClaimID, t.ValidatorID) || t.ExpectedNeeds < 1 || t.ExpectedNeeds > MaxNeeds || !unique(t.Needs, t.ExpectedNeeds) {
			return false
		}
		for _, id := range t.Needs {
			all[id] = true
		}
	}
	for _, n := range g.Needs {
		all[n.ID] = true
		for _, x := range n.DependsOn {
			if id, ok := strings.CutPrefix(x, "need."); ok {
				all[id] = true
			}
		}
	}
	return len(all) <= MaxNeeds
}

type seenIDs struct {
	evidence    map[string]bool
	deployments map[string]bool
	bindings    map[string]bool
	tasks       map[string]bool
}

func add(set map[string]bool, x string) bool {
	if set[x] || !ids(x) {
		return false
	}
	set[x] = true
	return true
}

func (d Deployment) validate(v Input, seen seenIDs) error {
	p, b, a := d.Read, d.Baseline, d.Candidate
	if d.Scope != v.Scope || p.Binding != d.Binding || !permitValid(p.Permit) || p.AuthorityRef == d.OwnerRef ||
		p.BaselineRef != b.EvidenceRef || p.CandidateRef != a.EvidenceRef || p.GraphRef != d.Graph.EvidenceRef ||
		!p.Covers(v.At, v.KnownAt) || !p.Covers(v.KnownAt, v.KnownAt) ||
		!p.Covers(b.At, v.KnownAt) || !p.Covers(a.At, v.KnownAt) {
		return ErrPermit
	}
	if !ids(d.ServiceRef, d.Revision, d.ToolRef, d.OwnerRef) || !add(seen.deployments, d.DeploymentID) || !add(seen.bindings, d.BindingID) ||
		!b.valid(d, v) || !a.valid(d, v) || !b.At.Before(a.At) || b.Tool.Name != a.Tool.Name ||
		!d.Graph.valid(d, v) || d.Offers == nil || len(d.Offers) > MaxOffers {
		return ErrInput
	}
	for _, ref := range []string{p.EvidenceRef, b.EvidenceRef, a.EvidenceRef, d.Graph.EvidenceRef} {
		if !add(seen.evidence, ref) {
			return ErrInput
		}
	}
	claims, validators := map[string]bool{}, map[string]bool{}
	for _, t := range d.Graph.Tasks {
		if !add(seen.tasks, t.ID) || !add(claims, t.ClaimID) || !add(validators, t.ValidatorID) {
			return ErrInput
		}
	}
	for _, n := range d.Graph.Needs {
		if !add(seen.evidence, n.EvidenceRef) {
			return ErrInput
		}
	}
	if !d.History.valid(d, v, seen) {
		return ErrInput
	}
	offers := map[string]bool{}
	for _, o := range d.Offers {
		if !add(offers, o.ID) || !ids(o.SourceRef, o.ToolRevision, o.CandidateRef) ||
			o.Permit.Binding != d.Binding || !permitValid(o.Permit.Permit) ||
			!ids(o.Permit.SourceRef, o.Permit.CandidateRef, o.Permit.ToolRevision) || !unique(o.Permit.Needs, MaxNeeds) || !add(seen.evidence, o.Permit.EvidenceRef) ||
			!unique(o.Needs, MaxNeeds) || len(o.Needs) == 0 || o.Minutes <= 0 || o.Minutes > 1440 {
			return ErrInput
		}
	}
	return nil
}

func decode(raw []byte) (Input, error) {
	if len(raw) == 0 || len(raw) > MaxInput || !json.Valid(raw) || !utf8.Valid(raw) ||
		bytes.Count(raw, []byte("{")) > 4096 || bytes.Count(raw, []byte("[")) > 2048 || bytes.Count(raw, []byte(",")) > 16000 {
		return Input{}, ErrInput
	}
	var v Input
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&v) != nil || v.Schema != InputSchema || v.Mode != "synthetic" ||
		!ids(v.TenantID, v.Region, v.Environment) || !stamps(v.At, v.KnownAt) || v.KnownAt.Before(v.At) ||
		len(v.Deployments) == 0 || len(v.Deployments) > MaxDeployments {
		return Input{}, ErrInput
	}
	actual, err := evidence.HashJSON(raw)
	expected, e := evidence.HashValue(v)
	if err != nil || e != nil || actual != expected {
		return Input{}, ErrInput
	}
	seen := seenIDs{evidence: map[string]bool{}, deployments: map[string]bool{}, bindings: map[string]bool{}, tasks: map[string]bool{}}
	for _, d := range v.Deployments {
		if err := d.validate(v, seen); err != nil {
			return Input{}, err
		}
	}
	return v, nil
}
