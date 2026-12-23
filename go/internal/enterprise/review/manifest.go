// Package review packages evidence for an independently authorized offline replay.
package review

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	Schema             = "catchclaw.offline-review/v1"
	DisclosureSchema   = "catchclaw.review-disclosure/v1"
	CaseFile           = "crm-case.json"
	CRMResultFile      = "crm-result.json"
	BehaviorResultFile = "behavior-result.json"
	ManifestFile       = "manifest.json"
	maxEntries         = 512
	maxEntryBytes      = 32 << 20
	maxArchiveBytes    = 64 << 20
)

type Build struct {
	Version    string `json:"version"`
	GoVersion  string `json:"go_version"`
	Platform   string `json:"platform"`
	Commit     string `json:"commit,omitempty"`
	Modified   bool   `json:"modified,omitempty"`
	Executable string `json:"executable_digest"`
}

type Disclosure struct {
	Schema           string     `json:"schema"`
	Scope            risk.Scope `json:"scope"`
	AuthorizationRef string     `json:"authorization_ref"`
	RecipientRef     string     `json:"recipient_ref"`
	RetainUntil      time.Time  `json:"retain_until"`
	RunRefs          []string   `json:"source_run_refs"`
}

type Entry struct {
	Name     string `json:"name"`
	Digest   string `json:"sha256"`
	Size     int64  `json:"size"`
	SourceID string `json:"source_id,omitempty"`
	RunRef   string `json:"source_run_ref,omitempty"`
}

type Manifest struct {
	Schema     string            `json:"schema"`
	DataClass  string            `json:"data_class"`
	Scope      risk.Scope        `json:"scope"`
	At         time.Time         `json:"at"`
	Build      Build             `json:"build"`
	Disclosure Disclosure        `json:"disclosure"`
	Sources    []ingest.Source   `json:"sources"`
	RuleSets   []string          `json:"rule_sets"`
	TaskID     string            `json:"task_id,omitempty"`
	KnownAt    *time.Time        `json:"known_at,omitempty"`
	Summary    map[string]string `json:"summary"`
	Entries    []Entry           `json:"entries"`
}

// PacketName maps a normalized run identity to its standard packet filename.
func PacketName(runRef string) string {
	return "run-" + strings.TrimPrefix(runRef, evidence.HashPrefix) + ".json"
}

func (m Manifest) validate() error {
	if m.Schema != Schema || m.DataClass != "synthetic" || !m.Scope.Valid() || m.At.IsZero() ||
		m.Build.Version == "" || m.Build.GoVersion == "" || m.Build.Platform == "" || !evidence.IsHash(m.Build.Executable) ||
		len(m.Entries) == 0 || len(m.Entries) >= maxEntries || len(m.RuleSets) == 0 ||
		len(m.Summary) != 2 || m.Summary["en"] == "" || m.Summary["zh-Hans"] == "" {
		return fmt.Errorf("invalid offline review manifest")
	}
	disclosure := m.Disclosure
	if disclosure.Schema != DisclosureSchema || disclosure.Scope != m.Scope || !textRef(disclosure.AuthorizationRef) ||
		!textRef(disclosure.RecipientRef) || !disclosure.RetainUntil.After(m.At) || len(disclosure.RunRefs) == 0 {
		return fmt.Errorf("review requires disclosure authority, recipient, retention and explicit run references")
	}
	scope := ingest.Scope{Environment: m.Scope.Environment, Connector: m.Scope.Connector}
	sources := map[string]bool{}
	for _, src := range m.Sources {
		if src.Scope != scope || !textRef(src.ID) || src.Schema == "" || sources[src.ID] {
			return fmt.Errorf("review sources must be distinct and in the disclosed scope")
		}
		sources[src.ID] = true
	}
	runs := make(map[string]bool, len(disclosure.RunRefs))
	for _, ref := range disclosure.RunRefs {
		if !evidence.IsHash(ref) || runs[ref] {
			return fmt.Errorf("disclosed run references must be valid and distinct")
		}
		runs[ref] = true
	}
	names := map[string]bool{}
	var total int64
	for _, entry := range m.Entries {
		if names[entry.Name] || !evidence.IsHash(entry.Digest) || entry.Size <= 0 || entry.Size > maxEntryBytes {
			return fmt.Errorf("invalid or duplicate review member %q", entry.Name)
		}
		names[entry.Name] = true
		total += entry.Size
		if entry.RunRef != "" {
			if !runs[entry.RunRef] || !sources[entry.SourceID] || entry.Name != PacketName(entry.RunRef) {
				return fmt.Errorf("review packet is outside the declared run and source list")
			}
			delete(runs, entry.RunRef)
			continue
		}
		if entry.SourceID != "" || (entry.Name != CaseFile && entry.Name != CRMResultFile && entry.Name != BehaviorResultFile) {
			return fmt.Errorf("unexpected review member %q", entry.Name)
		}
	}
	crm := m.TaskID == ""
	if len(runs) != 0 || total > maxArchiveBytes || crm != names[CaseFile] || crm != names[CRMResultFile] || crm == names[BehaviorResultFile] ||
		(crm && m.KnownAt != nil) || (m.KnownAt != nil && m.KnownAt.IsZero()) {
		return fmt.Errorf("review manifest does not cover its declared evidence and results")
	}
	return nil
}

// Authorize checks the independently configured recipient and effective source
// registrations before evidence members are read.
func (m Manifest) Authorize(policy ingest.Policy, now time.Time) error {
	if err := m.validate(); err != nil {
		return err
	}
	if !now.Before(m.Disclosure.RetainUntil) {
		return fmt.Errorf("review disclosure has expired")
	}
	scope := ingest.Scope{Environment: m.Scope.Environment, Connector: m.Scope.Connector}
	if m.Scope.TenantID != policy.TenantID || m.Scope.Region != policy.Region || policy.DataClass != "synthetic" ||
		policy.Purpose != "risk_assessment" || policy.ReviewerFor(scope) != m.Disclosure.RecipientRef {
		return fmt.Errorf("review scope or recipient is outside the independent policy")
	}
	for _, source := range m.Sources {
		if _, err := policy.Authorize(source.ID, m.Scope.Region); err != nil || !slices.Contains(policy.Sources, source) {
			return fmt.Errorf("review source %q is outside the independent policy", source.ID)
		}
	}
	return nil
}

func textRef(s string) bool { return s != "" && strings.TrimSpace(s) == s && len(s) <= 256 }

func sortedSources(sources []ingest.Source) []ingest.Source {
	items := slices.Clone(sources)
	slices.SortFunc(items, func(a, b ingest.Source) int { return cmp.Compare(a.ID, b.ID) })
	return items
}
