package delegation

import "slices"

// authority follows explicit parent IDs. An actor label, task name or nearby
// timestamp can never serve as an edge in the delegation chain.
func (x *index) authority(a *assessment, c Call) {
	var path []Grant
	visited := ids{}
	for next := c.GrantID; next != ""; {
		if visited[next] {
			a.missing("delegation_cycle")
			return
		}
		if len(path) >= maxDepth {
			a.missing("delegation_depth_limit")
			return
		}
		visited[next] = true
		g, ok := inspect(x, a, "grant", x.grants[next])
		if !ok {
			return
		}
		if c.TaskID != g.TaskID {
			a.missing("grant_task_mismatch")
			return
		}
		if !required(g.Issuer, g.Delegate) {
			a.missing("delegation_identity_missing")
			return
		}
		path = append(path, g)
		next = g.ParentID
	}
	slices.Reverse(path)
	root := path[0]
	principals := ids{root.Issuer: true}
	for i, g := range path {
		if principals[g.Delegate] {
			a.missing("delegation_cycle")
			return
		}
		principals[g.Delegate] = true
		if i > 0 {
			parent := path[i-1]
			if parent.Delegate != g.Issuer {
				a.missing("delegation_identity_conflict")
				return
			}
			if g.At.Before(parent.At) {
				a.missing("delegation_order_conflict")
				return
			}
		}
	}
	a.Initiator, a.Agent, a.Owner = root.Issuer, root.Delegate, root.Owner
	a.Chain = []string{root.Issuer}
	if a.Owner == "" {
		a.missing("owner_missing")
	}
	if path[len(path)-1].Delegate != c.Actor {
		a.violation("delegate_mismatch")
	}
	for i, g := range path {
		a.Chain = append(a.Chain, g.Delegate)
		a.GrantIDs = append(a.GrantIDs, g.GrantID)
		if g.At.After(c.At) {
			a.violation("grant_issued_after_call")
		}
		if !g.hasInterval() {
			a.missing("grant_interval_missing")
		} else {
			switch {
			case c.At.Before(g.ValidFrom):
				a.violation("grant_not_yet_valid")
			case !c.At.Before(g.ValidUntil):
				a.violation("grant_expired")
			case a.Effect == "completed" && !a.lastEffect.Before(g.ValidUntil):
				a.violation("grant_expired_before_effect")
			}
		}
		if !g.hasScope() {
			a.missing("grant_scope_missing")
		} else if !slices.Contains(g.Permissions, c.Permission) {
			a.violation("outside_authorized_scope")
		}
		if i > 0 {
			a.compare(path[i-1], g)
		}
		if row := x.revocations[g.GrantID]; row != nil {
			rev, ok := inspect(x, a, "revocation", row)
			if !ok {
				continue
			}
			switch {
			case rev.TaskID != g.TaskID || rev.At.Before(g.At):
				a.missing("revocation_binding_mismatch")
			case !rev.At.After(c.At):
				a.violation("grant_revoked")
			case a.Effect == "completed" && !rev.At.After(a.lastEffect):
				a.violation("revoked_before_effect")
			}
		}
	}
}

func (g Grant) hasScope() bool {
	// An explicit empty set grants nothing. An absent list is unknown.
	return g.Permissions != nil && !slices.ContainsFunc(g.Permissions, func(p Permission) bool { return !p.valid() })
}

func (g Grant) hasInterval() bool {
	return !g.ValidFrom.IsZero() && g.ValidFrom.Before(g.ValidUntil)
}

func (a *assessment) compare(parent, child Grant) {
	if !parent.CanDelegate {
		a.violation("delegation_not_permitted")
	}
	if parent.hasInterval() && (child.At.Before(parent.ValidFrom) || !child.At.Before(parent.ValidUntil)) {
		a.violation("delegated_outside_parent_window")
	}
	if parent.hasInterval() && child.hasInterval() &&
		(child.ValidFrom.Before(parent.ValidFrom) || child.ValidUntil.After(parent.ValidUntil)) {
		a.violation("delegation_interval_widened")
	}
	if parent.hasScope() && child.hasScope() {
		for _, p := range child.Permissions {
			if _, ok := slices.BinarySearchFunc(parent.Permissions, p, comparePermission); !ok {
				a.violation("delegation_scope_widened")
				break
			}
		}
	}
}
