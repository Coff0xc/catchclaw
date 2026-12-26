package workbench

import "cmp"

// Ingress case identity includes a binding and route. A later registration
// can therefore have a different case ID for the same scoped endpoint. Resolve
// which case is current before checking whether it can supply a deployment.
// An unresolved newer row must never expose a superseded mapping.
//
// Supply cases already use the deployment ID as their subject. Keep that
// original identifier searchable even when an advisory is historical.
func (w snapshot) endpointDeployments() map[string]string {
	type endpoint struct {
		scope Scope
		name  string
	}
	type selection struct {
		current *Case
		tied    bool
	}
	latest := make(map[endpoint]selection)
	for i := range w.Cases {
		c := &w.Cases[i]
		if c.Kind != "ingress" || len(c.Events) == 0 {
			continue
		}
		key := endpoint{c.Scope, c.Subject}
		pick := latest[key]
		old := pick.current
		if old == nil {
			latest[key] = selection{current: c}
			continue
		}
		order := cmp.Or(c.At.Compare(old.At), c.Events[0].KnownAt.Compare(old.Events[0].KnownAt))
		switch {
		case order > 0:
			latest[key] = selection{current: c}
		case order == 0:
			latest[key] = selection{current: old, tied: true}
		}
	}
	ids := make(map[string]string, len(latest))
	for _, pick := range latest {
		if id := currentDeploymentID(pick.current); !pick.tied && id != "" {
			ids[pick.current.ID] = id
		}
	}
	return ids
}
