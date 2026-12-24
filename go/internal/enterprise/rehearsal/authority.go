package rehearsal

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	maxLease  = 2 * time.Minute
	freshness = 30 * time.Second
)

func ref(v any) string {
	out, err := evidence.HashValue(v)
	if err != nil {
		return ""
	}
	return out
}

func stamp(t time.Time) bool {
	return !t.IsZero() && t.Location() == time.UTC && t.Nanosecond()%int(time.Millisecond) == 0
}

func (p *replay) reserve(id string) bool {
	if !ingest.EvidenceReference(id) || !strings.HasPrefix(id, "demo-") || p.reserved[strings.ToLower(id)] {
		return false
	}
	p.reserved[strings.ToLower(id)] = true
	return true
}

// Only these synthetic identities can authorize their respective actions.
// The CRM change board cannot issue a pause, recovery or compensation grant.
type roles struct{ issuer, approver, holder string }

// crmreview already validates the shape of the policy and keeps its
// native authorities separate. Extend that check to the local drill roles
// that the CRM evaluator cannot know about.
func separateSources(raw []byte) bool {
	var document struct {
		Policy ingest.Policy `json:"policy"`
	}
	if json.Unmarshal(raw, &document) != nil || len(document.Policy.Sources) == 0 {
		return false
	}
	reserved := []string{"observer:crm-preflight", "observer:crm-availability", "observer:crm-rollback"}
	for _, action := range []string{"apply", "pause", "resume", "compensate"} {
		r := forAction(action)
		reserved = append(reserved, r.approver, r.holder, r.issuer)
	}
	for _, source := range document.Policy.Sources {
		for _, role := range reserved {
			if strings.EqualFold(source.ID, role) || strings.EqualFold(source.AuthorityRef, role) {
				return false
			}
		}
	}
	return true
}

func forAction(action string) roles {
	switch action {
	case "apply":
		return roles{"team:crm-change-leases", "reviewer:crm-change-board", "executor:crm-change"}
	case "compensate":
		return roles{"team:crm-rollback-leases", "reviewer:crm-rollback", "executor:crm-rollback"}
	case "pause":
		return roles{"team:crm-isolation-leases", "reviewer:crm-isolation", "executor:crm-isolation"}
	case "resume":
		return roles{"team:crm-recovery-leases", "reviewer:crm-recovery", "executor:crm-recovery"}
	default:
		return roles{}
	}
}

func (p *replay) permit(g *Permit, action, object string, after, at time.Time) outcome {
	if g == nil || g.KnownAt.After(p.in.KnownAt) {
		return outcome{"pending", action + "_grant_missing"}
	}
	who := forAction(action)
	switch {
	case g.Scope != p.in.Scope || object == "" || g.ObjectRef != object || g.Action != action:
		return outcome{"blocked", action + "_grant_mismatch"}
	case who.issuer == "" || g.IssuerRef != who.issuer || g.ApproverRef != who.approver || g.HolderRef != who.holder ||
		strings.EqualFold(g.ApproverRef, g.HolderRef) || !p.reserve(g.GrantRef):
		return outcome{"blocked", action + "_not_independent"}
	case !stamp(at) || !stamp(g.GrantedAt) || !stamp(g.KnownAt) || !stamp(g.ExpiresAt) || !g.GrantedAt.After(after) ||
		g.KnownAt.Before(g.GrantedAt) || !g.KnownAt.Before(at) || !at.Before(g.ExpiresAt) || g.ExpiresAt.Sub(g.GrantedAt) > maxLease ||
		g.ExpiresAt.After(p.crm.Plan.Template.ReviewExpiresAt):
		return outcome{"blocked", action + "_lease_invalid"}
	case !g.RevokedAt.IsZero() || !g.RevocationKnownAt.IsZero():
		if !stamp(g.RevokedAt) || !stamp(g.RevocationKnownAt) || g.RevokedAt.Before(g.GrantedAt) || g.RevocationKnownAt.Before(g.RevokedAt) {
			return outcome{"blocked", action + "_revocation_invalid"}
		}
		// Late notice of an earlier withdrawal still invalidates the action.
		if !g.RevocationKnownAt.After(p.in.KnownAt) && !g.RevokedAt.After(at) {
			return outcome{"blocked", action + "_grant_revoked"}
		}
	}
	return outcome{}
}

func (p *replay) witness(w Witness, role, object, revision string, after, by time.Time) outcome {
	if !stamp(w.At) || !stamp(w.KnownAt) || w.KnownAt.After(p.in.KnownAt) || w.At.After(p.in.At) {
		return outcome{"pending", role + "_evidence_missing"}
	}
	if w.Scope != p.in.Scope || w.AuthorityRef != "observer:crm-"+role || w.ObjectRef != object || object == "" || !p.reserve(w.EvidenceRef) {
		return outcome{"blocked", role + "_evidence_mismatch"}
	}
	if w.Revision != revision {
		return outcome{"blocked", role + "_revision_drift"}
	}
	if w.KnownAt.Before(w.At) || !w.At.After(after) || w.KnownAt.After(by) || (role != "preflight" && w.At.Sub(after) > freshness) {
		return outcome{"blocked", role + "_observation_stale"}
	}
	return outcome{}
}
