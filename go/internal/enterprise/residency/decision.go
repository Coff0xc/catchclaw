// Package residency decides which representation a local, synthetic export
// may place at an operator-designated site. It never grants workspace access,
// opens a destination or determines geographical location.
package residency

import (
	"errors"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	Schema         = "catchclaw.workbench-residency/v1"
	MaxPolicyBytes = 64 << 10
	Backup         = "backup"
	Restore        = "restore"
	Audit          = "audit-page"
	Support        = "support-counts"
)

var ErrDenied = errors.New("a current, private site designation for this scope, purpose and evidence class is required")

type Scope struct {
	TenantID    string `json:"tenant_id"`
	Region      string `json:"region"`
	Environment string `json:"environment"`
}

type Site struct {
	ID        string `json:"id"`
	Region    string `json:"region"`
	Directory string `json:"directory"`
}

type Grant struct {
	SiteID            string    `json:"site_id"`
	DestinationRegion string    `json:"destination_region"`
	Purpose           string    `json:"purpose"`
	EvidenceClass     string    `json:"evidence_class"`
	NotBefore         time.Time `json:"not_before"`
	ExpiresAt         time.Time `json:"expires_at"`
}

type Policy struct {
	Schema string  `json:"schema"`
	Mode   string  `json:"mode"`
	Scope  Scope   `json:"scope"`
	Sites  []Site  `json:"sites"`
	Grants []Grant `json:"grants"`
}

// Request uses the caller's independently authorized scope. The local
// operation fixes the purpose and evidence class, never incoming data.
type Request struct {
	Scope                  Scope
	Action, SiteID, Parent string
}

type Decision struct {
	Site                   Site
	Purpose, EvidenceClass string
	CrossRegion            bool
}

type use struct{ purpose, class string }

func operation(action string) use {
	switch action {
	case Backup:
		return use{"backup", "workspace_snapshot"}
	case Restore:
		return use{"restore", "workspace_database"}
	case Audit:
		return use{"audit", "audit_page"}
	case Support:
		return use{"support", "support_counts"}
	default:
		return use{}
	}
}

func (s Scope) valid() bool {
	return ingest.EvidenceReference(s.TenantID) && ingest.EvidenceReference(s.Region) && ingest.EvidenceReference(s.Environment)
}

func (s Site) valid() bool {
	return ingest.EvidenceReference(s.ID) && ingest.EvidenceReference(s.Region) &&
		filepath.IsAbs(s.Directory) && filepath.Clean(s.Directory) == s.Directory &&
		!strings.ContainsAny(s.Directory, "\x00\r\n") && filepath.Dir(s.Directory) != s.Directory
}

// Overlap also catches nested destinations. The filesystem adapter checks
// real directory identities before the policy is applied and at publication.
func Overlap(a, b string) bool {
	under := func(parent, child string) bool {
		rel, err := filepath.Rel(parent, child)
		return err == nil && filepath.IsLocal(rel)
	}
	return under(a, b) || under(b, a)
}

// Decode binds the exact operator file to a separately provisioned pin.
// Canonical round-trip equality rejects aliases, omitted and unknown fields.
func Decode(raw []byte, pin string) (Policy, error) {
	var p Policy
	if len(raw) == 0 || len(raw) > MaxPolicyBytes || !utf8.Valid(raw) || evidence.HashBytes(raw) != pin ||
		ingest.DecodeDocument(raw, &p) != nil || p.Schema != Schema || p.Mode != "synthetic" || !p.Scope.valid() ||
		len(p.Sites) == 0 || len(p.Sites) > 32 || len(p.Grants) == 0 || len(p.Grants) > 128 {
		return Policy{}, ErrDenied
	}
	wire, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(p)
	if err != nil || typedErr != nil || wire != typed {
		return Policy{}, ErrDenied
	}
	return p, nil
}

// Decide requires one unambiguous designation. Only allowlisted support
// counts may cross a region boundary. An unrelated invalid grant rejects
// the policy instead of creating a broad fallback.
func (p Policy) Decide(q Request, now time.Time) (Decision, error) {
	need := operation(q.Action)
	if need == (use{}) || p.Schema != Schema || p.Mode != "synthetic" || !p.Scope.valid() || p.Scope != q.Scope || now.IsZero() {
		return Decision{}, ErrDenied
	}
	sites := map[string]Site{}
	for _, s := range p.Sites {
		if !s.valid() {
			return Decision{}, ErrDenied
		}
		for _, registered := range sites {
			if registered.ID == s.ID || Overlap(registered.Directory, s.Directory) {
				return Decision{}, ErrDenied
			}
		}
		sites[s.ID] = s
	}
	destination, ok := sites[q.SiteID]
	if !ok || destination.Directory != q.Parent {
		return Decision{}, ErrDenied
	}
	type match struct {
		site string
		use
	}
	seen := map[match]bool{}
	var allowed bool
	for _, g := range p.Grants {
		site, ok := sites[g.SiteID]
		kind := use{g.Purpose, g.EvidenceClass}
		key := match{g.SiteID, kind}
		if !ok || site.Region != g.DestinationRegion || seen[key] || g.NotBefore.IsZero() || !g.NotBefore.Before(g.ExpiresAt) ||
			g.NotBefore.Location() != time.UTC || g.ExpiresAt.Location() != time.UTC {
			return Decision{}, ErrDenied
		}
		switch kind {
		case operation(Support):
		case operation(Backup), operation(Restore), operation(Audit):
			if site.Region != p.Scope.Region {
				return Decision{}, ErrDenied
			}
		default:
			return Decision{}, ErrDenied
		}
		seen[key] = true
		if site.ID == q.SiteID && kind == need && !now.Before(g.NotBefore) && now.Before(g.ExpiresAt) {
			allowed = true
		}
	}
	if !allowed {
		return Decision{}, ErrDenied
	}
	return Decision{Site: destination, Purpose: need.purpose, EvidenceClass: need.class, CrossRegion: destination.Region != p.Scope.Region}, nil
}
