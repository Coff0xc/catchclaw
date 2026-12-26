package changeimpact

import (
	"bytes"
	"cmp"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/toolchange"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type sources struct {
	in         Input
	catalog    catalog.Report
	tools      toolchange.Report
	digest     string
	current    map[string]Route
	corrected  map[string]bool
	incomplete map[string]bool
}

func exact(raw []byte, target any) bool {
	if !utf8.Valid(raw) || ingest.DecodeDocument(raw, target) != nil {
		return false
	}
	wire, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(target)
	return err == nil && typedErr == nil && wire == typed
}

func ids(values ...string) bool {
	for _, value := range values {
		if len(value) > 64 || !ingest.EvidenceReference(value) {
			return false
		}
	}
	return true
}

func distinct(values ...string) bool {
	if !ids(values...) {
		return false
	}
	seen := map[string]bool{}
	for _, v := range values {
		key := strings.ToLower(v)
		if seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}

func stamp(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Nanosecond()%int(time.Millisecond) == 0
}

func pair(at, known time.Time) bool {
	return stamp(at) && stamp(known) && !known.Before(at)
}

func validWindow(w catalog.Window) bool {
	if !stamp(w.ValidFrom) || !stamp(w.ValidUntil) || !w.ValidFrom.Before(w.ValidUntil) || !stamp(w.KnownAt) {
		return false
	}
	if w.RevokedAt.IsZero() {
		return w.RevocationKnownAt.IsZero()
	}
	return pair(w.RevokedAt, w.RevocationKnownAt) && !w.RevokedAt.Before(w.ValidFrom) && !w.RevokedAt.After(w.ValidUntil)
}

func endpoint(e catalog.Endpoint) bool { return ids(e.SourceID, e.ExternalRef, e.BindingID) }

func (d Deployment) valid(scope catalog.Scope) bool {
	p := d.Read
	if p.Scope != scope || !validWindow(p.Window) || !endpoint(p.Actor) || !endpoint(p.Deployment) ||
		!ids(p.AuthorityRef, p.EvidenceRef, p.ServiceRef, p.DeploymentID, p.BindingID, p.Revision, p.ToolRef, p.AgentID, p.GraphRef, p.ModelID, p.PolicyID,
			p.Inventory.SourceID, p.Inventory.Authority, p.Inventory.Connector, p.Configuration.SourceID, p.Configuration.Authority, p.Configuration.Connector, p.Routes.SourceID, p.Routes.AuthorityRef) ||
		!distinct(p.BaselineRef, p.PreviousRef, p.CandidateRef) {
		return false
	}
	for _, s := range []*Setting{d.Baseline, d.Previous, d.Candidate} {
		if s == nil {
			continue
		}
		if !pair(s.At, s.KnownAt) || !ids(s.BindingID, s.ModelID, s.PolicyID, s.ModelRevision, s.PolicyRevision, s.EvidenceRef) || s.ApprovalAbove < 0 || s.ApprovalAbove > 1_000_000_000 ||
			s.AllowedActions == nil || len(s.AllowedActions) > 32 || !distinct(s.AllowedActions...) {
			return false
		}
		slices.Sort(s.AllowedActions)
	}
	return true
}

func (m Route) valid(scope catalog.Scope) bool {
	return m.Scope == scope && endpoint(m.Actor) && ids(m.ServiceRef, m.DeploymentID, m.BindingID, m.Revision, m.ToolRef, m.AgentID, m.TaskID, m.SourceRef, m.EvidenceRef, m.Action, m.PolicyID) &&
		(m.Execution == "direct" && m.ModelID == "" || m.Execution == "model") &&
		(m.ModelID == "" || ids(m.ModelID)) && m.Units >= 0 && m.Units <= 1_000_000_000 && m.Version > 0 && m.Version <= 1_000_000 && pair(m.At, m.KnownAt)
}

// Trim exact retries before computing the fingerprint. A missing revision
// invalidates the task even if the last available row looks plausible.
func (x *sources) revisions(seen map[string]bool, tasks map[string]bool) error {
	in := &x.in
	slices.SortFunc(in.Routes, func(a, b Route) int {
		return cmp.Or(strings.Compare(a.TaskID, b.TaskID), cmp.Compare(a.Version, b.Version))
	})
	in.Routes = slices.Compact(in.Routes)
	for i, m := range in.Routes {
		if !m.valid(in.Scope) || !tasks[m.TaskID] || seen[m.EvidenceRef] {
			return ErrInput
		}
		seen[m.EvidenceRef] = true
		if i > 0 && in.Routes[i-1].TaskID == m.TaskID {
			last := in.Routes[i-1]
			if last.Version == m.Version || !m.KnownAt.After(last.KnownAt) {
				return ErrInput
			}
		}
		if m.KnownAt.After(in.KnownAt) || m.At.After(in.At) {
			continue
		}
		prev := x.current[m.TaskID]
		if prev.Version+1 != m.Version {
			x.incomplete[m.TaskID] = true
		}
		if prev.Version != 0 && (prev.Binding != m.Binding || prev.Actor != m.Actor || prev.AgentID != m.AgentID || prev.SourceRef != m.SourceRef || prev.ModelID != m.ModelID || prev.PolicyID != m.PolicyID) {
			x.corrected[m.TaskID] = true
		}
		x.current[m.TaskID] = m
	}
	return nil
}

func (x *sources) normalize() error {
	in := &x.in
	slices.SortFunc(in.Assets.Batches, func(a, b catalog.Batch) int {
		return cmp.Or(strings.Compare(a.SourceID, b.SourceID), strings.Compare(a.ID, b.ID))
	})
	in.Assets.Batches = slices.CompactFunc(in.Assets.Batches, func(a, b catalog.Batch) bool {
		return a.ID == b.ID && a.SourceID == b.SourceID && reflect.DeepEqual(a, b)
	})
	seen := map[string]bool{}
	tasks := map[string]bool{}
	owners := map[string]bool{}
	slices.SortFunc(in.Tools.Deployments, func(a, b toolchange.Deployment) int { return strings.Compare(a.DeploymentID, b.DeploymentID) })
	for _, t := range in.Tools.Deployments {
		owners[t.DeploymentID] = true
		for _, r := range t.Graph.Tasks {
			tasks[r.ID] = true
		}
		for _, ref := range []string{t.Read.EvidenceRef, t.Graph.EvidenceRef, t.Baseline.EvidenceRef, t.Candidate.EvidenceRef, t.History.EvidenceRef} {
			seen[ref] = true
		}
		for _, n := range t.Graph.Needs {
			seen[n.EvidenceRef] = true
		}
		for _, c := range t.History.Calls {
			seen[c.EvidenceRef] = true
		}
		for _, c := range t.History.Receipts {
			seen[c.EvidenceRef] = true
		}
		for _, o := range t.Offers {
			seen[o.Permit.EvidenceRef] = true
		}
	}
	slices.SortFunc(in.Deployments, func(a, b Deployment) int { return strings.Compare(a.Read.DeploymentID, b.Read.DeploymentID) })
	for _, d := range in.Deployments {
		if !owners[d.Read.DeploymentID] || !d.valid(in.Scope) || seen[d.Read.EvidenceRef] {
			return ErrInput
		}
		delete(owners, d.Read.DeploymentID)
		seen[d.Read.EvidenceRef] = true
		for _, s := range []*Setting{d.Baseline, d.Previous, d.Candidate} {
			if s != nil {
				if seen[s.EvidenceRef] {
					return ErrInput
				}
				seen[s.EvidenceRef] = true
			}
		}
	}
	if err := x.revisions(seen, tasks); err != nil {
		return err
	}
	facts := *in
	facts.Index = nil
	var err error
	x.digest, err = evidence.HashValue(facts)
	return err
}

func decode(raw []byte) (*sources, error) {
	x := &sources{current: map[string]Route{}, corrected: map[string]bool{}, incomplete: map[string]bool{}}
	in := &x.in
	if len(raw) == 0 || len(raw) > MaxInput || bytes.Count(raw, []byte("{")) > 8192 || bytes.Count(raw, []byte("[")) > 4096 ||
		!exact(raw, in) || in.Schema != InputSchema || in.Mode != "synthetic" || !pair(in.At, in.KnownAt) ||
		in.Deployments == nil || len(in.Deployments) > toolchange.MaxDeployments || in.Routes == nil || len(in.Routes) > maxTasks*8 ||
		in.Tools.Scope != in.Scope || in.Assets.Scope != in.Scope || !in.Tools.At.Equal(in.At) || !in.Assets.At.Equal(in.At) ||
		!in.Tools.KnownAt.Equal(in.KnownAt) || !in.Assets.KnownAt.Equal(in.KnownAt) {
		return nil, ErrInput
	}
	tools, err := json.Marshal(in.Tools)
	if err != nil {
		return nil, ErrInput
	}
	if x.tools, err = toolchange.Evaluate(tools); err != nil {
		return nil, err
	}
	inventory, err := json.Marshal(in.Assets)
	if err != nil {
		return nil, ErrInput
	}
	if x.catalog, err = catalog.Evaluate(inventory); err != nil {
		return nil, ErrInput
	}
	if err := x.normalize(); err != nil {
		return nil, err
	}
	return x, nil
}
