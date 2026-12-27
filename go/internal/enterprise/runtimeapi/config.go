// Package runtimeapi assembles the governed enterprise evidence endpoints.
package runtimeapi

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/assetgraph"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/crossplatform"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/livefeed"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

const (
	ConfigSchema         = "catchclaw.runtime-service/v1"
	maxConfigBytes       = 1 << 20
	maxConsumers         = 256
	maxMappings          = 256
	maxLeaseSize         = 256
	maxCredentialHistory = 8192
)

const (
	CapabilityStatus     = "status"
	CapabilityPreflight  = "preflight"
	CapabilityCorrelate  = "correlate"
	CapabilityAudit      = "audit"
	CapabilityAdmission  = "admission"
	CapabilityOperations = "operations"
	CapabilityAssets     = "assets"
)

// Config comes from an operator-controlled file. It is never supplied by an
// event producer or a proposed action. Revision guards every file change.
type Config struct {
	Schema                          string                       `json:"schema"`
	Revision                        uint64                       `json:"revision"`
	Feed                            livefeed.Config              `json:"feed"`
	Consumers                       []ConsumerGrant              `json:"consumers"`
	Mappings                        []crossplatform.MappingSet   `json:"mappings"`
	AssetRelations                  []assetgraph.RelationMapping `json:"asset_relations,omitempty"`
	MaxSourceAgeSeconds             int                          `json:"max_source_age_seconds"`
	SnapshotLimit                   int                          `json:"snapshot_limit"`
	MaxAuditEntries                 uint64                       `json:"max_audit_entries"`
	EnableFieldWorkspace            bool                         `json:"enable_field_workspace,omitempty"`
	BackgroundPreflightIntervalMS   int                          `json:"background_preflight_interval_ms,omitempty"`
	BackgroundPreflightBatchLimit   int                          `json:"background_preflight_batch_limit,omitempty"`
	BackgroundAssetIntervalMS       int                          `json:"background_asset_interval_ms,omitempty"`
	BackgroundCorrelationIntervalMS int                          `json:"background_correlation_interval_ms,omitempty"`
}

type ConsumerGrant struct {
	ID           string         `json:"consumer_id"`
	Generation   uint64         `json:"generation"`
	TokenSHA256  string         `json:"token_sha256"`
	NotBefore    time.Time      `json:"not_before"`
	ExpiresAt    time.Time      `json:"expires_at"`
	Revoked      bool           `json:"revoked,omitempty"`
	Scopes       []ingest.Scope `json:"scopes"`
	Capabilities []string       `json:"capabilities"`
}

func (g ConsumerGrant) active(now time.Time) bool {
	return !g.Revoked && !now.Before(g.NotBefore) && now.Before(g.ExpiresAt)
}

func (g ConsumerGrant) permits(capability string, scope ingest.Scope) bool {
	return slices.Contains(g.Capabilities, capability) && slices.Contains(g.Scopes, scope)
}

func (g ConsumerGrant) covers(set crossplatform.MappingSet) bool {
	if !slices.Contains(g.Capabilities, CapabilityCorrelate) || len(set.Required) == 0 {
		return false
	}
	for _, endpoint := range set.Required {
		if !slices.Contains(g.Scopes, endpoint.Scope) {
			return false
		}
	}
	return true
}

func (c Config) consumer(id string) (ConsumerGrant, bool) {
	for _, grant := range c.Consumers {
		if grant.ID == id {
			return grant, true
		}
	}
	return ConsumerGrant{}, false
}

func (c Config) mapping(root string) (crossplatform.MappingSet, bool) {
	for _, set := range c.Mappings {
		if set.RootTaskID == root {
			return set, true
		}
	}
	return crossplatform.MappingSet{}, false
}

func validDigest(s string) bool {
	value, err := hex.DecodeString(s)
	return err == nil && len(value) == sha256.Size && strings.ToLower(s) == s && strings.Trim(s, "0") != ""
}

func validToken(s string) bool {
	if len(s) < 32 || len(s) > maxLeaseSize {
		return false
	}
	for _, r := range s {
		if r <= ' ' || r > '~' {
			return false
		}
	}
	return true
}

func tokenMatches(digest, token string) bool {
	if !validToken(token) {
		return false
	}
	value, err := hex.DecodeString(digest)
	if err != nil || len(value) != sha256.Size {
		return false
	}
	actual := sha256.Sum256([]byte(token))
	return subtle.ConstantTimeCompare(value, actual[:]) == 1
}

// Strict decoding checks duplicate/unknown fields using the existing ingest
// contract and decodes the original integers afterwards. A canonicalizer may
// otherwise turn a large number into a rounded value.
func decodeStrict(raw []byte, target any) error {
	if err := ingest.DecodeDocument(raw, target); err != nil {
		return err
	}
	return json.Unmarshal(raw, target)
}

func ReadConfig(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, errors.New("runtime config unavailable")
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxConfigBytes {
		return Config{}, errors.New("runtime config is not a bounded regular file")
	}
	raw, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if err != nil || len(raw) > maxConfigBytes {
		return Config{}, errors.New("runtime config unavailable")
	}
	var config Config
	if err := decodeStrict(raw, &config); err != nil {
		return Config{}, errors.New("invalid runtime config JSON")
	}
	if err := config.Validate(); err != nil {
		return Config{}, err
	}
	return config, nil
}

func (c Config) Validate() error {
	policy := c.Feed.Policy
	if c.Schema != ConfigSchema || c.Revision == 0 ||
		policy.Schema != ingest.PolicySchema || policy.Purpose != ingest.RuntimePurpose ||
		(policy.DataClass != "synthetic" && policy.DataClass != "field") ||
		!ingest.EvidenceReference(policy.TenantID) || !ingest.EvidenceReference(policy.Region) ||
		len(policy.Sources) == 0 || len(c.Consumers) > maxConsumers ||
		len(c.Mappings) > maxMappings || c.MaxSourceAgeSeconds < 1 || c.MaxSourceAgeSeconds > 86400 ||
		c.SnapshotLimit < 0 || c.SnapshotLimit > 256 || c.MaxAuditEntries < 1 || c.MaxAuditEntries > 1000000 {
		return errors.New("invalid runtime service contract or limits")
	}
	if c.BackgroundPreflightIntervalMS != 0 &&
		(c.BackgroundPreflightIntervalMS < 100 || c.BackgroundPreflightIntervalMS > 600000 || c.SnapshotLimit != 0) ||
		c.BackgroundPreflightBatchLimit < 0 || c.BackgroundPreflightBatchLimit > livefeed.MaxPreflightSegmentBatches {
		return errors.New("invalid background preflight limits or snapshot mode")
	}
	if c.BackgroundAssetIntervalMS != 0 && (c.BackgroundAssetIntervalMS < 100 || c.BackgroundAssetIntervalMS > 600000) {
		return errors.New("invalid background asset interval")
	}
	if c.BackgroundCorrelationIntervalMS != 0 && (c.BackgroundCorrelationIntervalMS < 100 ||
		c.BackgroundCorrelationIntervalMS > 600000 || c.SnapshotLimit != 0) {
		return errors.New("invalid background correlation interval or snapshot mode")
	}
	scopes := make(map[ingest.Scope]bool, len(policy.Sources))
	for _, source := range policy.Sources {
		scopes[source.Scope] = true
	}
	digests := make(map[string]bool, len(c.Consumers)+len(c.Feed.Grants))
	for _, grant := range c.Feed.Grants {
		digests[grant.TokenSHA256] = true
	}
	ids := make(map[string]bool, len(c.Consumers))
	for _, grant := range c.Consumers {
		if !ingest.EvidenceReference(grant.ID) || grant.Generation == 0 || ids[grant.ID] ||
			!validDigest(grant.TokenSHA256) || digests[grant.TokenSHA256] ||
			grant.NotBefore.IsZero() || !grant.ExpiresAt.After(grant.NotBefore) ||
			len(grant.Scopes) == 0 || len(grant.Capabilities) == 0 {
			return errors.New("invalid or overlapping consumer grant")
		}
		ids[grant.ID], digests[grant.TokenSHA256] = true, true
		seenScopes := make(map[ingest.Scope]bool, len(grant.Scopes))
		for _, scope := range grant.Scopes {
			if !scopes[scope] || seenScopes[scope] {
				return errors.New("consumer scope is not uniquely registered")
			}
			seenScopes[scope] = true
		}
		seenCapabilities := make(map[string]bool, len(grant.Capabilities))
		for _, capability := range grant.Capabilities {
			if seenCapabilities[capability] ||
				!slices.Contains([]string{CapabilityStatus, CapabilityPreflight, CapabilityCorrelate, CapabilityAudit, CapabilityAdmission, CapabilityOperations, CapabilityAssets}, capability) {
				return errors.New("unrecognized or duplicate consumer capability")
			}
			seenCapabilities[capability] = true
		}
	}
	roots := make(map[string]bool, len(c.Mappings))
	for _, set := range c.Mappings {
		if roots[set.RootTaskID] || set.TenantID != policy.TenantID || set.Region != policy.Region {
			return errors.New("mapping root is duplicated or outside the service scope")
		}
		if err := crossplatform.ValidateMappings(policy, set); err != nil {
			return errors.New("invalid operator mapping registration")
		}
		roots[set.RootTaskID] = true
	}
	if err := assetgraph.ValidateRelations(policy, c.AssetRelations); err != nil {
		return errors.New("invalid operator asset relation registration")
	}
	return nil
}

func configDigest(c Config) (string, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return evidence.HashBytes(raw), nil
}

// controlRecord retains earlier consumer generations and mapping revisions to
// detect operator file rollback and prevent previously retired credentials
// from becoming valid after a restart.
type controlRecord struct {
	Revision       uint64                       `json:"revision"`
	Digest         string                       `json:"digest"`
	Grants         []ConsumerGrant              `json:"grants"`
	Mappings       []crossplatform.MappingSet   `json:"mappings"`
	AssetRelations []assetgraph.RelationMapping `json:"asset_relations,omitempty"`
	Credentials    []credentialStamp            `json:"credential_history"`
}

// Keep a second digest of all historical credential verifiers. A verifier
// cannot move between producer and consumer identities or be reactivated.
type credentialStamp struct {
	Digest     string `json:"digest"`
	Role       string `json:"role"`
	ID         string `json:"id"`
	Generation uint64 `json:"generation"`
	Retired    bool   `json:"retired"`
}

func registerCredential(history map[string]credentialStamp, role, id, digest string, generation uint64, revoked bool) error {
	key := evidence.HashBytes([]byte(digest))
	if prior, found := history[key]; found {
		if prior.Role != role || prior.ID != id || (!revoked && (prior.Retired || prior.Generation != generation)) {
			return errors.New("historical credential cannot be reassigned or reactivated")
		}
		if revoked {
			prior.Retired = true
			history[key] = prior
		}
		return nil
	}
	history[key] = credentialStamp{key, role, id, generation, revoked}
	return nil
}

func nextControl(previous controlRecord, config Config) (controlRecord, error) {
	digest, err := configDigest(config)
	if err != nil {
		return controlRecord{}, err
	}
	switch {
	case config.Revision < previous.Revision:
		return controlRecord{}, errors.New("runtime config revision rolled back")
	case config.Revision == previous.Revision:
		if previous.Digest != digest {
			return controlRecord{}, errors.New("runtime config revision conflicts")
		}
		return previous, nil
	}
	next := controlRecord{
		Revision: config.Revision, Digest: digest,
		Grants: slices.Clone(config.Consumers), Mappings: slices.Clone(config.Mappings),
		AssetRelations: slices.Clone(config.AssetRelations),
	}
	history := make(map[string]credentialStamp, len(previous.Credentials))
	for _, stamp := range previous.Credentials {
		if !evidence.IsHash(stamp.Digest) || (stamp.Role != "producer" && stamp.Role != "consumer") ||
			stamp.ID == "" || stamp.Generation == 0 || history[stamp.Digest].Digest != "" {
			return controlRecord{}, errors.New("invalid credential generation history")
		}
		history[stamp.Digest] = stamp
	}
	for _, source := range config.Feed.Grants {
		if err := registerCredential(history, "producer", source.SourceID, source.TokenSHA256, source.Generation, source.Revoked); err != nil {
			return controlRecord{}, err
		}
	}
	for _, grant := range config.Consumers {
		if err := registerCredential(history, "consumer", grant.ID, grant.TokenSHA256, grant.Generation, grant.Revoked); err != nil {
			return controlRecord{}, err
		}
	}
	for _, old := range previous.Grants {
		for _, grant := range config.Consumers {
			if grant.ID != old.ID && grant.TokenSHA256 == old.TokenSHA256 {
				return controlRecord{}, errors.New("credential cannot move between consumer identities")
			}
		}
		for _, source := range config.Feed.Grants {
			if source.TokenSHA256 == old.TokenSHA256 {
				return controlRecord{}, errors.New("consumer credential cannot become a producer credential")
			}
		}
		current, found := config.consumer(old.ID)
		switch {
		case !found:
			old.Revoked = true
			next.Grants = append(next.Grants, old)
			if err := registerCredential(history, "consumer", old.ID, old.TokenSHA256, old.Generation, true); err != nil {
				return controlRecord{}, err
			}
		case current.Generation < old.Generation:
			return controlRecord{}, errors.New("consumer generation rolled back")
		case current.Generation == old.Generation && !reflect.DeepEqual(current, old):
			return controlRecord{}, errors.New("consumer generation conflicts")
		case current.Generation > old.Generation && !current.Revoked && current.TokenSHA256 == old.TokenSHA256:
			return controlRecord{}, errors.New("new consumer generation requires a new credential")
		}
	}
	if len(next.Grants) > maxConsumers {
		return controlRecord{}, errors.New("consumer registration history limit exceeded")
	}
	if len(history) > maxCredentialHistory {
		return controlRecord{}, errors.New("runtime credential history limit exceeded")
	}
	for _, stamp := range history {
		next.Credentials = append(next.Credentials, stamp)
	}
	slices.SortFunc(next.Credentials, func(a, b credentialStamp) int {
		return strings.Compare(a.Digest, b.Digest)
	})
	// A mapping set can be withdrawn from the active configuration. Retain its
	// recorded history and require later reuse to preserve the old revisions.
	for _, old := range previous.Mappings {
		current, found := config.mapping(old.RootTaskID)
		if !found {
			next.Mappings = append(next.Mappings, old)
			continue
		}
		for _, earlier := range old.Mappings {
			found := slices.ContainsFunc(current.Mappings, func(later crossplatform.Mapping) bool {
				return reflect.DeepEqual(later, earlier)
			})
			if !found {
				return controlRecord{}, fmt.Errorf("operator mapping history changed")
			}
		}
	}
	if len(next.Mappings) > maxMappings {
		return controlRecord{}, errors.New("mapping registration history limit exceeded")
	}
	// Asset relations require explicit versioned withdrawal. A later file
	// cannot erase or rewrite any previously recorded mapping revision.
	for _, earlier := range previous.AssetRelations {
		if !slices.ContainsFunc(next.AssetRelations, func(later assetgraph.RelationMapping) bool {
			return reflect.DeepEqual(later, earlier)
		}) {
			return controlRecord{}, errors.New("operator asset relation history changed")
		}
	}
	return next, nil
}
