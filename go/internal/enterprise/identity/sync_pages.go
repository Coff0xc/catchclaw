package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	SyncManifestSchema = "catchclaw.directory-manifest/v1"
	SyncPageSchema     = "catchclaw.directory-page/v1"
	maxSyncPages       = 256
	maxDeliveries      = 2 * maxSyncPages
	maxSyncBytes       = 8 << 20
)

var (
	ErrSyncScope    = errors.New("sync_identity_or_scope_invalid")
	ErrSyncBase     = errors.New("sync_base_invalid_or_changed")
	ErrSyncManifest = errors.New("sync_expected_manifest_invalid")
	ErrSyncTime     = errors.New("sync_version_or_time_invalid")
	ErrSyncPage     = errors.New("sync_page_missing_or_conflicting")
	ErrSyncCoverage = errors.New("sync_membership_incomplete")
	ErrSyncApproval = errors.New("sync_change_approval_required")
	ErrSyncStore    = errors.New("sync_receipt_unavailable_or_conflicting")
	ErrSyncPublish  = errors.New("sync_publication_not_confirmed")
)

// ExportVersion binds every individual page to the operator-approved export.
// No provider, file path or account mapping is taken from browser input.
type ExportVersion struct {
	BatchID      string    `json:"batch_id"`
	Scope        Scope     `json:"scope"`
	Issuer       string    `json:"issuer"`
	ClientID     string    `json:"client_id"`
	TenantClaim  string    `json:"tenant_claim"`
	TenantValue  string    `json:"tenant_value"`
	ConfigDigest string    `json:"config_digest"`
	BaseDigest   string    `json:"base_digest"`
	Generation   uint64    `json:"generation"`
	AsOf         time.Time `json:"as_of"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type PageReference struct {
	Kind       string `json:"kind"`
	StartIndex int    `json:"start_index"`
	Items      int    `json:"items"`
	Digest     string `json:"digest"`
}

type DirectoryManifest struct {
	Schema string `json:"schema"`
	ExportVersion
	UserCount       int             `json:"user_count"`
	GroupCount      int             `json:"group_count"`
	MemberCounts    map[string]int  `json:"member_counts"`
	WithdrawnUsers  []string        `json:"withdrawn_users"`
	WithdrawnGroups []string        `json:"withdrawn_groups"`
	Pages           []PageReference `json:"pages"`
	Broker          *BrokerSnapshot `json:"broker,omitempty"`
}

type DirectoryPage[T any] struct {
	Schema string `json:"schema"`
	ExportVersion
	Kind string  `json:"kind"`
	List List[T] `json:"list"`
}

func exactDigest(value string) bool {
	return len(value) == len(evidence.HashPrefix)+64 && evidence.IsHash(value)
}

func (m DirectoryManifest) valid(c Config, configID string) bool {
	return m.Schema == SyncManifestSchema && ingest.EvidenceReference(m.BatchID) &&
		m.Scope == c.Scope && m.Issuer == c.Issuer && m.ClientID == c.ClientID && m.TenantClaim == c.TenantClaim &&
		m.TenantValue == c.TenantValue && m.ConfigDigest == configID && exactDigest(m.BaseDigest) &&
		m.UserCount >= 0 && m.UserCount <= maxUsers && m.GroupCount >= 0 && m.GroupCount <= maxGroups &&
		m.MemberCounts != nil && len(m.MemberCounts) == m.GroupCount && m.WithdrawnUsers != nil && m.WithdrawnGroups != nil &&
		len(m.WithdrawnUsers) <= maxUsers+maxAccounts && len(m.WithdrawnGroups) <= maxGroups*2 &&
		len(m.Pages) >= 2 && len(m.Pages) <= maxSyncPages
}

// Require exact raw-byte pins, even for repeated deliveries. Page names
// have no meaning and never select a resource, tenant or publication order.
func collectPages(dir *os.Root, m DirectoryManifest) (map[string][]byte, error) {
	wanted := make(map[string][]byte, len(m.Pages))
	for _, ref := range m.Pages {
		_, exists := wanted[ref.Digest]
		if exists || !exactDigest(ref.Digest) || ref.Kind != "users" && ref.Kind != "groups" {
			return nil, ErrSyncManifest
		}
		wanted[ref.Digest] = nil
	}
	file, err := dir.Open(".")
	if err != nil {
		return nil, ErrSyncPage
	}
	defer file.Close()
	names, err := file.Readdirnames(maxDeliveries + 1)
	if err != nil || len(names) < len(wanted) || len(names) > maxDeliveries {
		return nil, ErrSyncPage
	}
	total := 0
	for _, name := range names {
		if !ingest.EvidenceReference(name) || strings.Contains(name, ":") || !strings.HasSuffix(name, ".json") {
			return nil, ErrSyncPage
		}
		raw, err := syncRead(dir, name, maxDirectoryBytes)
		total += len(raw)
		if err != nil || total > maxSyncBytes {
			return nil, ErrSyncPage
		}
		hash := evidence.HashBytes(raw)
		seen, ok := wanted[hash]
		if !ok || seen != nil && !bytes.Equal(seen, raw) {
			return nil, ErrSyncPage
		}
		wanted[hash] = raw
	}
	for _, raw := range wanted {
		if raw == nil {
			return nil, ErrSyncPage
		}
	}
	return wanted, nil
}

func assembleList[T any](m DirectoryManifest, pages map[string][]byte, kind string, count int) (List[T], error) {
	out := List[T]{Schemas: []string{ListSchema}, TotalResults: count, StartIndex: 1, ItemsPerPage: count, Resources: make([]T, 0, count)}
	refs := slices.Clone(m.Pages)
	slices.SortFunc(refs, func(a, b PageReference) int {
		if a.StartIndex < b.StartIndex {
			return -1
		}
		if a.StartIndex > b.StartIndex {
			return 1
		}
		return 0
	})
	seen := false
	for _, ref := range refs {
		if ref.Kind != kind {
			continue
		}
		if ref.StartIndex != len(out.Resources)+1 || ref.Items < 0 || ref.Items > count-len(out.Resources) ||
			ref.Items == 0 && (count != 0 || seen) {
			return List[T]{}, ErrSyncPage
		}
		var p DirectoryPage[T]
		if _, err := decodeDocument(pages[ref.Digest], &p); err != nil || p.Schema != SyncPageSchema || p.ExportVersion != m.ExportVersion ||
			p.Kind != kind || !schema(p.List.Schemas, ListSchema) || p.List.StartIndex != ref.StartIndex ||
			p.List.TotalResults != count || p.List.ItemsPerPage != ref.Items || p.List.Resources == nil ||
			len(p.List.Resources) != ref.Items {
			return List[T]{}, ErrSyncPage
		}
		seen = true
		out.Resources = append(out.Resources, p.List.Resources...)
	}
	if !seen || len(out.Resources) != count {
		return List[T]{}, ErrSyncPage
	}
	return out, nil
}

func (m DirectoryManifest) assemble(cfg Config, dir *os.Root) (Directory, error) {
	pages, err := collectPages(dir, m)
	if err != nil {
		return Directory{}, err
	}
	users, err := assembleList[User](m, pages, "users", m.UserCount)
	if err != nil {
		return Directory{}, err
	}
	groups, err := assembleList[Group](m, pages, "groups", m.GroupCount)
	if err != nil {
		return Directory{}, err
	}
	counts := make(map[string]int, len(groups.Resources))
	for _, g := range groups.Resources {
		counts[g.ID] = len(g.Members)
	}
	if !maps.Equal(counts, m.MemberCounts) {
		return Directory{}, ErrSyncCoverage
	}
	d := Directory{Schema: DirectorySchema, Scope: m.Scope, Issuer: m.Issuer, TenantValue: m.TenantValue,
		Generation: m.Generation, AsOf: m.AsOf, ExpiresAt: m.ExpiresAt, Complete: true, Users: users, Groups: groups, Broker: m.Broker}
	if cfg.Schema == BrokerConfigSchema {
		d.Schema = BrokerDirectorySchema
	}
	return d, nil
}

// Absence of a previously seen or explicitly configured ID is accepted
// only as a named withdrawal from the independently pinned manifest.
func (m DirectoryManifest) withdrawals(cfg Config, base, next Directory) bool {
	users, groups := map[string]bool{}, map[string]bool{}
	for _, u := range cfg.Users {
		users[u.UserID] = true
	}
	for _, g := range cfg.Groups {
		groups[g.GroupID] = true
	}
	for _, u := range base.Users.Resources {
		users[u.ID] = true
	}
	for _, g := range base.Groups.Resources {
		groups[g.ID] = true
	}
	for _, u := range next.Users.Resources {
		if groups[u.ID] {
			return false
		}
		delete(users, u.ID)
	}
	for _, g := range next.Groups.Resources {
		if users[g.ID] {
			return false
		}
		delete(groups, g.ID)
	}
	return declared(users, m.WithdrawnUsers) && declared(groups, m.WithdrawnGroups)
}

func declared(absent map[string]bool, listed []string) bool {
	for _, id := range listed {
		if !absent[id] {
			return false
		}
		delete(absent, id)
	}
	return len(absent) == 0
}

func syncDocument(d Directory) ([]byte, string, error) {
	raw, err := json.Marshal(d)
	if err != nil || len(raw) > maxDirectoryBytes {
		return nil, "", ErrSyncCoverage
	}
	id, err := decodeDocument(raw, &Directory{})
	if err != nil {
		return nil, "", ErrSyncCoverage
	}
	return raw, id, nil
}
