package priority

import (
	"cmp"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var (
	errInput   = errors.New("expected bounded synthetic impact contexts for one scope and cutoff")
	errBinding = errors.New("refresh the priority template for the current scope, case history and effective revision")
)

func validRefs(refs ...string) bool {
	for _, r := range refs {
		if !ingest.EvidenceReference(r) {
			return false
		}
	}
	return true
}

func validWindow(w catalog.Window) bool {
	return !w.ValidFrom.IsZero() && !w.KnownAt.IsZero() && w.ValidFrom.Before(w.ValidUntil) &&
		(w.RevokedAt.IsZero() && w.RevocationKnownAt.IsZero() ||
			!w.RevokedAt.IsZero() && !w.RevokedAt.Before(w.ValidFrom) && !w.RevokedAt.After(w.ValidUntil) && !w.RevocationKnownAt.Before(w.RevokedAt))
}

// Resolve late revocations only when they were observable at the supplied
// knowledge cutoff. Never consult the machine clock during an offline replay.
func windowState(w catalog.Window, at, known time.Time) string {
	switch {
	case known.Before(w.KnownAt) || at.Before(w.ValidFrom):
		return "unavailable"
	case !w.RevokedAt.IsZero() && !at.Before(w.RevokedAt) && !known.Before(w.RevocationKnownAt):
		return "revoked"
	case !w.Covers(at, known):
		return "expired"
	}
	return ""
}

func (s Source) valid() bool {
	return validRefs(s.ID, s.Authority, s.Evidence) && s.ID != s.Authority && s.ID != s.Evidence && s.Authority != s.Evidence
}

func (c Context) valid() bool {
	if !validWindow(c.Window) || !slices.Contains([]string{"unknown", "public", "internal", "restricted"}, c.Sensitivity) ||
		!slices.Contains([]string{"unknown", "standard", "important", "critical"}, c.Criticality) {
		return false
	}
	blank := c.Source == (Source{}) && c.Sensitivity == "unknown" && c.Criticality == "unknown" && c.Control == nil
	if !blank && !c.Source.valid() {
		return false
	}
	if v := c.Control; v != nil {
		if !ingest.EvidenceReference(v.ID) || !v.Source.valid() || !validWindow(v.Window) {
			return false
		}
		if r := v.Readback; r != nil {
			return validRefs(r.ClaimRef, r.ControlID) && r.Source.valid() && validWindow(r.Window) &&
				(r.State == "effective" || r.State == "ineffective")
		}
	}
	return true
}

func (a Anchor) matches(in Input) bool {
	return a.Scope == in.Scope && evidence.IsHash(evidence.HashPrefix+a.CaseID) && evidence.IsHash(a.CaseDigest) &&
		a.Round > 0 && a.Subject != "" && ingest.EvidenceReference(a.Connector) &&
		(a.Kind == "ingress" || a.Kind == "supply" || a.Kind == "behavior") &&
		(a.Risk == risk.Confirmed || a.Risk == risk.Unknown || a.Risk == risk.Clear) &&
		!a.At.IsZero() && !a.KnownAt.Before(a.At) && !in.At.Before(a.At) && !in.KnownAt.Before(a.KnownAt)
}

// Evaluate joins the supplied context to one immutable set of case anchors.
// Missing entries remain visible as evidence gaps. The same observation can
// be delivered more than once, but conflicting rows cannot elect a winner.
func Evaluate(in Input, anchors []Anchor) (Report, error) {
	if in.Schema != InputSchema || in.Mode != "synthetic" || in.At.IsZero() || in.KnownAt.Before(in.At) ||
		!validRefs(in.Scope.TenantID, in.Scope.Region, in.Scope.Environment) || len(anchors) == 0 || len(anchors) > MaxCases ||
		in.Contexts == nil || len(in.Contexts) > MaxCases {
		return Report{}, errInput
	}
	expected := make(map[string]Binding, len(anchors))
	for _, a := range anchors {
		if _, duplicate := expected[a.CaseID]; duplicate || !a.matches(in) {
			return Report{}, errBinding
		}
		expected[a.CaseID] = a.Binding
	}
	rows := make(map[string]Context, len(in.Contexts))
	used := map[string]bool{}
	for _, c := range in.Contexts {
		id := c.Binding.CaseID
		if b, ok := expected[id]; !ok || b != c.Binding {
			return Report{}, errBinding
		}
		if !c.valid() {
			return Report{}, errInput
		}
		if old, duplicate := rows[id]; duplicate {
			if digest(old) != digest(c) {
				return Report{}, errors.New("conflicting priority contexts for one case")
			}
			continue
		}
		if v := c.Control; v != nil {
			if used[v.Source.Evidence] || v.Readback != nil && used[v.Readback.Source.Evidence] {
				return Report{}, errors.New("control evidence repeated across case bindings")
			}
			used[v.Source.Evidence] = true
			if v.Readback != nil {
				used[v.Readback.Source.Evidence] = true
			}
		}
		rows[id] = c
	}
	out := Report{Schema: ReportSchema, Mode: in.Mode, Scope: in.Scope, At: in.At, KnownAt: in.KnownAt}
	for _, a := range anchors {
		out.Decisions = append(out.Decisions, assess(a, rows[a.CaseID], in))
	}
	slices.SortFunc(out.Decisions, func(a, b Decision) int {
		return cmp.Or(cmp.Compare(a.Rank, b.Rank), cmp.Compare(a.CaseID, b.CaseID))
	})
	return out, nil
}

// Only fixed JSON structures with validated timestamps reach this helper.
func digest(v any) string {
	h, _ := evidence.HashValue(v)
	return h
}

func (a Anchor) complete() bool {
	return !a.Conflict && a.DeploymentID != "" && a.Revision != "" && (a.Kind != "supply" || a.Version != "")
}

func independentlyObserved(a Anchor, c Context, v Control, r Readback) bool {
	if !a.complete() || r.Binding != a.Binding || r.ControlID != v.ID || r.ClaimRef != v.Source.Evidence ||
		r.State != "effective" || r.Window.ValidFrom.Before(a.At) || r.Window.ValidFrom.Before(v.Window.ValidFrom) ||
		r.Window.KnownAt.Before(r.Window.ValidFrom) || r.Window.KnownAt.Before(v.Window.KnownAt) ||
		r.Window.KnownAt.Before(a.KnownAt) {
		return false
	}
	// Treat role aliases and re-used receipt IDs as a missing second source.
	reserved := []string{a.Owner, a.Connector, a.CaseID, a.CaseDigest, c.Source.ID, c.Source.Authority, c.Source.Evidence,
		v.ID, v.Source.ID, v.Source.Authority, v.Source.Evidence}
	reserved = append(reserved, a.Reserved...)
	for _, ref := range []string{r.Source.ID, r.Source.Authority, r.Source.Evidence} {
		if slices.ContainsFunc(reserved, func(x string) bool { return strings.EqualFold(ref, x) }) {
			return false
		}
	}
	return true
}

func controlState(a Anchor, c Context, in Input) string {
	v := c.Control
	if v == nil {
		return "none"
	}
	if v.Binding != a.Binding {
		return "unverified"
	}
	if s := windowState(v.Window, in.At, in.KnownAt); s != "" {
		return s
	}
	r := v.Readback
	if r == nil || !independentlyObserved(a, c, *v, *r) {
		return "unverified"
	}
	if s := windowState(r.Window, in.At, in.KnownAt); s != "" {
		return s
	}
	return "verified"
}

func assess(a Anchor, c Context, in Input) Decision {
	d := Decision{CaseID: a.CaseID, Kind: a.Kind, Subject: a.Subject, Owner: a.Owner, Risk: a.Risk, Consequence: "unknown",
		Sensitivity: "unknown", Criticality: "unknown", Control: "none", Gaps: []string{}, EvidenceRefs: []string{a.CaseDigest}}
	if a.Owner == "" {
		d.Gaps = append(d.Gaps, "owner_missing")
	}
	if !a.complete() {
		d.Gaps = append(d.Gaps, "runtime_incomplete")
	}
	if c.Binding.CaseID == "" {
		d.Gaps = append(d.Gaps, "context_missing")
	} else if s := windowState(c.Window, in.At, in.KnownAt); s != "" {
		d.Gaps = append(d.Gaps, "context_"+s)
	} else {
		d.Sensitivity, d.Criticality = c.Sensitivity, c.Criticality
		if c.Source != (Source{}) {
			d.EvidenceRefs = append(d.EvidenceRefs, digest(c.Source))
		}
		d.Control = controlState(a, c, in)
		switch d.Control {
		case "none":
		case "verified":
			d.Reasons = append(d.Reasons, "control_verified")
			d.EvidenceRefs = append(d.EvidenceRefs, digest(c.Control.Source), digest(c.Control.Readback.Source))
		default:
			if d.Control == "unavailable" {
				d.Control = "unverified"
			}
			d.Gaps = append(d.Gaps, "control_"+d.Control)
		}
	}
	if d.Sensitivity == "unknown" || d.Criticality == "unknown" {
		d.Gaps = append(d.Gaps, "classification_missing")
	}
	if a.Kind == "behavior" && a.Risk == risk.Confirmed && !a.Conflict && len(a.EffectRefs) > 0 {
		d.Consequence = "confirmed"
		d.EvidenceRefs = append(d.EvidenceRefs, a.EffectRefs...)
	} else if a.Risk != risk.Clear {
		d.Gaps = append(d.Gaps, "consequence_unknown")
	}
	d.order(a)
	return d
}

func (d *Decision) order(a Anchor) {
	high := d.Criticality == "critical" || d.Sensitivity == "restricted"
	if high {
		d.Reasons = append(d.Reasons, "high_impact_reported")
	}
	lane, rank, why := "monitor", 4, "monitor_current"
	switch {
	case d.Consequence == "confirmed":
		lane, rank, why = "respond", 1, "confirmed_consequence"
	case a.Conflict || a.Risk == risk.Unknown:
		lane, rank, why = "verify", 3, "verify_risk"
		if high {
			lane, rank, why = "verify_urgent", 2, "verify_high_impact"
		}
	case a.Reopened:
		lane, rank, why = "respond", 1, "risk_recurred"
	case a.Review:
		lane, rank, why = "review", 3, "review_required"
	case a.Risk == risk.Confirmed:
		lane, rank, why = "respond", 2, "risk_confirmed"
		if !high && d.Control == "verified" && d.Sensitivity != "unknown" && d.Criticality != "unknown" {
			rank = 3
		}
	}
	d.Lane, d.Rank = lane, rank
	d.Reasons = append(d.Reasons, why)
}
