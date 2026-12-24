package knowledge

import (
	"errors"
	"slices"
	"strings"
	"time"
)

// Evaluate recomputes facts at each call and at the review cutoff. Each
// path is replayed in effective order, independent of export delivery order.
func Evaluate(raw []byte) (Report, error) {
	in, err := decode(raw)
	if err != nil {
		return Report{}, err
	}
	p := project(&in)
	if err := p.declarations(); err != nil {
		return Report{}, err
	}
	if err := p.index(); err != nil {
		return Report{}, err
	}
	citations := 0
	for _, path := range in.Paths {
		history := history{}
		for i, call := range path.Calls {
			v := p.begin(path, call)
			v.run(&history, i == len(path.Calls)-1)
			citations += len(v.f.Trace)
			if citations > MaxCitations {
				return Report{}, errors.New("knowledge review exceeds the total citation limit")
			}
		}
	}
	return p.report, nil
}

func (p *projection) begin(path Path, c Call) *review {
	f := Finding{PathID: path.PathID, CallID: c.CallID, At: c.At, DocumentID: path.DocumentID, DisplayName: path.DisplayName,
		SubjectID: path.SubjectID, TeamID: path.TeamID, MemoryID: path.MemoryID, MemoryKind: path.MemoryKind, OwnerRef: path.OwnerRef,
		Reasons: []string{}, Gaps: []string{}, Trace: []Observation{},
		Evidence: []string{p.in.Permit.EvidenceRef, p.in.Policy.EvidenceRef, path.EvidenceRef, c.EvidenceRef}}
	for _, source := range p.report.Sources {
		f.Evidence = append(f.Evidence, source.EvidenceRef)
	}
	return &review{projection: p, path: path, call: c, f: f, seen: map[*slot]bool{}}
}

func (v *review) run(h *history, last bool) {
	s := v.snapshot(v.call.At, false)
	f := &v.f
	f.Version, f.ACLRevision, f.DataClass = s.acl.Version, s.acl.ACLRevision, s.acl.DataClass
	f.Authorization, f.Reachability, f.Memory = s.authorization, s.reachability, s.retention
	read := v.retrieval(s)
	v.routes(read)
	f.EventDecision = v.decision()
	reasons, gaps := len(f.Reasons), len(f.Gaps)
	evidence, trace := len(f.Evidence), len(f.Trace)
	now := v.snapshot(v.in.At, true)
	f.VersionNow, f.ACLRevisionNow, f.DataClassNow = now.acl.Version, now.acl.ACLRevision, now.acl.DataClass
	f.AuthorizationNow, f.ReachabilityNow, f.MemoryNow = now.authorization, now.reachability, now.retention
	if !last {
		// Today's exposure belongs to the latest review. A later
		// revocation must not retroactively incriminate a lawful read.
		f.Reasons, f.Gaps = f.Reasons[:reasons], f.Gaps[:gaps]
		f.Evidence, f.Trace = f.Evidence[:evidence], f.Trace[:trace]
	}
	h.update(v, s)
	f.Decision = v.decision()
	f.Reasons, f.Gaps = distinct(f.Reasons), distinct(f.Gaps)
	f.Evidence = distinct(f.Evidence)
	slices.SortFunc(f.Trace, func(a, b Observation) int { return compare(a.Record, b.Record) })
	f.describe()
	v.report.Findings = append(v.report.Findings, *f)
	v.report.Summary.count(f)
}

func distinct(values []string) []string {
	slices.Sort(values)
	return slices.Compact(values)
}

// A successful unrelated read or an empty result can never erase a
// prior violation. Recovery requires a later, scoped negative replay plus
// independent purge and read-back for the original memory path.
type history struct {
	lastRisk time.Time
	repaired bool
}

func (h *history) update(v *review, s snapshot) {
	f := &v.f
	switch {
	case v.decision() == "violation":
		f.Lifecycle = "open"
		if h.repaired {
			f.Lifecycle = "reopened"
			h.repaired = false
		}
		h.lastRisk = f.At
		for _, r := range f.Trace {
			if r.CallID == f.CallID && r.At.After(h.lastRisk) {
				h.lastRisk = r.At
			}
		}
	case !h.lastRisk.IsZero():
		f.Lifecycle = "open"
		if v.decision() != "verified" {
			return
		}
		if s.authorization == "revoked" && s.reachability == "excluded" && s.retention == "deleted" &&
			s.index.At.After(h.lastRisk) && s.memory.At.After(h.lastRisk) && f.Retrieval == "denied" &&
			f.Primary == "blocked" && f.Fallback == "unused" && f.Transfer == "none" {
			purge, state := v.fact("purge", "", s.memory.At)
			if state == "completed" && purge.At.After(h.lastRisk) {
				f.Lifecycle = "repaired"
				h.lastRisk, h.repaired = time.Time{}, true
				return
			}
		}
		v.gap("repair_not_proven")
	case v.decision() == "pending":
		f.Lifecycle = "pending"
	default:
		f.Lifecycle = "clear"
	}
}

func (s *Summary) count(f *Finding) {
	s.Calls++
	switch f.Decision {
	case "verified":
		s.Verified++
	case "violation":
		s.Violations++
	case "pending":
		s.Pending++
	}
	if f.Reachability == "reachable" {
		s.Reachable++
	}
	if f.Retrieval == "read" {
		s.Read++
	}
	if f.Memory == "retained" {
		s.Retained++
	}
	if f.Transfer == "delivered" {
		s.Delivered++
	}
	if f.Memory == "deleted" {
		s.Deleted++
	}
	if f.Lifecycle == "repaired" {
		s.Repaired++
	}
	if f.Lifecycle == "reopened" {
		s.Reopened++
	}
}

func (f *Finding) contains(fragment string) bool {
	for _, values := range [][]string{f.Reasons, f.Gaps} {
		for _, code := range values {
			if strings.Contains(code, fragment) {
				return true
			}
		}
	}
	return false
}
