package rehearsal

import (
	"maps"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crmreview"
)

// The receiver has one operation slot. Its only capability is moving exact
// in-memory bindings in the approved direction. There is no delivery hook.
type receiver struct {
	revision string
	bindings map[string]Binding
	original map[string]Binding
	saved    *receipt
}

type receipt struct {
	Key        string                      `json:"key"`
	RequestRef string                      `json:"request_ref"`
	GrantRef   string                      `json:"grant_ref"`
	At         time.Time                   `json:"at"`
	State      string                      `json:"state"`
	Revision   string                      `json:"revision"`
	Applied    []crmreview.ApprovedBinding `json:"applied"`
}

func (r *receiver) lookup(key, requestRef string) (receipt, bool) {
	if r.saved == nil || r.saved.Key != key || r.saved.RequestRef != requestRef {
		return receipt{}, false
	}
	row := *r.saved
	row.Applied = slices.Clone(row.Applied)
	return row, true
}

// A transport duplicate is checked before current version preconditions.
// The first write necessarily changed the revision. A reused key can only
// return the original receipt, never start a different operation.
func (r *receiver) accept(q Request, grant string, d Delivery) (receipt, bool) {
	if len(q.Targets) == 0 || d.Key != operationKey(q) || d.RequestRef != ref(q) {
		return receipt{}, false
	}
	if r.saved != nil {
		if grant != r.saved.GrantRef {
			return receipt{}, false
		}
		return r.lookup(d.Key, d.RequestRef)
	}
	if d.Kind != "submit" || r.revision != q.PreviousRevision {
		return receipt{}, false
	}
	for _, target := range q.Targets {
		if r.bindings[target.DeploymentID] != (Binding{target.DeploymentID, target.Release, target.From}) {
			return receipt{}, false
		}
	}
	result := receipt{Key: d.Key, RequestRef: d.RequestRef, GrantRef: grant, At: d.At, State: "applied", Revision: q.EffectiveRevision, Applied: slices.Clone(q.Targets)}
	switch d.Fault {
	case "rejected":
		result.State, result.Revision, result.Applied = "rejected", r.revision, nil
	case "partial", "drift":
		if len(q.Targets) < 2 {
			return receipt{}, false
		}
		result.State, result.Revision, result.Applied = "partial", q.EffectiveRevision+"-partial", result.Applied[:1]
	}
	for _, target := range result.Applied {
		r.bindings[target.DeploymentID] = Binding{target.DeploymentID, target.Release, target.To}
	}
	r.revision = result.Revision
	r.saved = &result
	if d.Fault == "drift" {
		r.revision = "unrelated-newer-revision"
	}
	return r.lookup(d.Key, d.RequestRef)
}

// Only exact, still-current partial writes can be reversed. Preserve all
// other bindings, and use a fresh revision even when restoring old values.
func (r *receiver) compensate(original receipt) bool {
	if r.saved == nil || ref(*r.saved) != ref(original) || original.State != "partial" || r.revision != original.Revision {
		return false
	}
	next := maps.Clone(r.bindings)
	for _, target := range original.Applied {
		if next[target.DeploymentID] != (Binding{target.DeploymentID, target.Release, target.To}) {
			return false
		}
		next[target.DeploymentID] = Binding{target.DeploymentID, target.Release, target.From}
	}
	if !maps.Equal(next, r.original) {
		return false
	}
	r.bindings, r.revision = next, original.Revision+"-compensated"
	return true
}
