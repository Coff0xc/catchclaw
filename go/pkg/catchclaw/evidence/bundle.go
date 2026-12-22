package evidence

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// BundleSchema identifies the serialized evidence bundle format.
const BundleSchema = "catchclaw.evidence-bundle/v1"

// MaxBundleBytes bounds a bundle read from disk.
const MaxBundleBytes = 64 << 20

// ErrBundle reports a structurally unusable bundle.
var ErrBundle = errors.New("evidence: invalid bundle")

// Bundle is a set of evidence items collected for one subject. It is the only
// artifact a verifier is allowed to reason from, which keeps producer formats
// outside the decision logic.
type Bundle struct {
	Schema    string `json:"schema"`
	CreatedAt string `json:"created_at"`
	Subject   string `json:"subject,omitempty"`
	Notes     string `json:"notes,omitempty"`
	Items     []Item `json:"items"`

	baseDir string
}

// NewBundle returns an empty bundle for a subject name or hash.
func NewBundle(subject string) *Bundle {
	return &Bundle{Schema: BundleSchema, CreatedAt: Now(), Subject: subject, Items: []Item{}}
}

// BaseDir is the directory that payload references resolve against.
func (b *Bundle) BaseDir() string { return b.baseDir }

// SetBaseDir pins the directory used to resolve payload references.
func (b *Bundle) SetBaseDir(dir string) { b.baseDir = dir }

// Seal normalizes every item, dropping duplicate identifiers.
func (b *Bundle) Seal() error {
	if b.Schema == "" {
		b.Schema = BundleSchema
	}
	if b.CreatedAt == "" {
		b.CreatedAt = Now()
	}
	if b.Items == nil {
		b.Items = []Item{}
	}
	seen := make(map[string]struct{}, len(b.Items))
	sealed := make([]Item, 0, len(b.Items))
	for _, item := range b.Items {
		if err := item.Seal(b.baseDir); err != nil {
			return err
		}
		if _, duplicate := seen[item.ID]; duplicate {
			continue
		}
		seen[item.ID] = struct{}{}
		sealed = append(sealed, item)
	}
	b.Items = sealed
	sort.Slice(b.Items, func(i, j int) bool { return b.Items[i].ID < b.Items[j].ID })
	return nil
}

// Add appends items, sealing them first. Items already present by identifier
// are ignored so repeated report imports stay idempotent.
func (b *Bundle) Add(items ...Item) (int, error) {
	if b.Items == nil {
		b.Items = []Item{}
	}
	seen := make(map[string]struct{}, len(b.Items))
	for _, item := range b.Items {
		seen[item.ID] = struct{}{}
	}
	added := 0
	for _, item := range items {
		if err := item.Seal(b.baseDir); err != nil {
			return added, err
		}
		if err := item.Validate(); err != nil {
			return added, err
		}
		if _, duplicate := seen[item.ID]; duplicate {
			continue
		}
		seen[item.ID] = struct{}{}
		b.Items = append(b.Items, item)
		added++
	}
	return added, nil
}

// MergeReport describes the outcome of combining two bundles.
type MergeReport struct {
	Added     int      `json:"added"`
	Duplicate int      `json:"duplicate"`
	Foreign   []string `json:"foreign_ids,omitempty"`
}

// Merge folds another bundle in. Identical items collapse; a collision on the
// same identifier with different content is impossible by construction, so a
// reported conflict means the caller supplied two bundles describing the same
// observation differently, which surfaces as Foreign for review.
func (b *Bundle) Merge(other *Bundle) (*MergeReport, error) {
	if other == nil {
		return &MergeReport{}, nil
	}
	report := &MergeReport{}
	byID := make(map[string]Item, len(b.Items))
	for _, item := range b.Items {
		byID[item.ID] = item
	}
	additions := make([]Item, 0, len(other.Items))
	for _, item := range other.Items {
		if existing, ok := byID[item.ID]; ok {
			report.Duplicate++
			if existing.Observation != item.Observation || existing.Outcome != item.Outcome {
				report.Foreign = append(report.Foreign, item.ID)
			}
			continue
		}
		additions = append(additions, item)
	}
	added, err := b.Add(additions...)
	if err != nil {
		return report, err
	}
	report.Added = added
	return report, nil
}

// Validate checks every item and cross-item uniqueness.
func (b *Bundle) Validate() error {
	if b.Schema != "" && b.Schema != BundleSchema {
		return fmt.Errorf("%w: unsupported schema %q", ErrBundle, b.Schema)
	}
	seen := make(map[string]struct{}, len(b.Items))
	for _, item := range b.Items {
		if err := item.Validate(); err != nil {
			return err
		}
		validID, err := item.CheckID()
		if err != nil {
			return fmt.Errorf("%w: check item %s identity: %v", ErrBundle, item.ID, err)
		}
		if !validID {
			return fmt.Errorf("%w: item %s identifier does not match its content", ErrBundle, item.ID)
		}
		integrity := item.Integrity(b.baseDir)
		switch integrity.Status {
		case IntegrityMismatch, IntegrityInvalid, IntegrityMissingFile:
			return fmt.Errorf("%w: item %s payload integrity is %s: %s", ErrBundle, item.ID, integrity.Status, integrity.Detail)
		}
		if _, duplicate := seen[item.ID]; duplicate {
			return fmt.Errorf("%w: duplicate item id %s", ErrBundle, item.ID)
		}
		seen[item.ID] = struct{}{}
	}
	return nil
}

// Save writes the bundle atomically with owner-only permissions where the
// platform supports them.
func (b *Bundle) Save(path string) error {
	if b.Schema == "" {
		b.Schema = BundleSchema
	}
	if b.Items == nil {
		b.Items = []Item{}
	}
	for index := range b.Items {
		if err := b.Items[index].MaterializePayload(b.baseDir); err != nil {
			return fmt.Errorf("materialize evidence item %s before save: %w", b.Items[index].ID, err)
		}
	}
	if err := b.Validate(); err != nil {
		return err
	}
	data, err := MarshalCanonical(b)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// LoadBundle reads and validates a bundle, anchoring payload references to the
// file's directory.
func LoadBundle(path string) (*Bundle, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, MaxBundleBytes+1))
	if err != nil {
		return nil, err
	}
	bundle, err := ParseBundleAt(data, filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return bundle, nil
}

// ParseBundleAt decodes and validates a bundle while resolving payload
// references relative to baseDir. The input size is checked before decoding.
func ParseBundleAt(data []byte, baseDir string) (*Bundle, error) {
	if len(data) > MaxBundleBytes {
		return nil, fmt.Errorf("%w: document exceeds %d bytes", ErrBundle, MaxBundleBytes)
	}
	var bundle Bundle
	if err := unmarshal(data, &bundle, "document"); err != nil {
		return nil, err
	}
	if bundle.Schema == "" {
		bundle.Schema = BundleSchema
	}
	if bundle.Schema != BundleSchema {
		return nil, fmt.Errorf("%w: unsupported schema %q", ErrBundle, bundle.Schema)
	}
	if bundle.Items == nil {
		bundle.Items = []Item{}
	}
	bundle.SetBaseDir(baseDir)
	if err := bundle.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	return &bundle, nil
}

// ParseBundle decodes a bundle document that is already in memory.
func ParseBundle(data []byte) (*Bundle, error) {
	if len(data) > MaxBundleBytes {
		return nil, fmt.Errorf("%w: document exceeds %d bytes", ErrBundle, MaxBundleBytes)
	}
	var bundle Bundle
	if err := unmarshal(data, &bundle, "document"); err != nil {
		return nil, err
	}
	if bundle.Schema == "" {
		bundle.Schema = BundleSchema
	}
	if bundle.Schema != BundleSchema {
		return nil, fmt.Errorf("%w: unsupported schema %q", ErrBundle, bundle.Schema)
	}
	if bundle.Items == nil {
		bundle.Items = []Item{}
	}
	if err := bundle.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBundle, err)
	}
	return &bundle, nil
}

// Find returns an item by identifier.
func (b *Bundle) Find(id string) (Item, bool) {
	for _, item := range b.Items {
		if item.ID == id {
			return item, true
		}
	}
	return Item{}, false
}

// Select returns items matching a filter. An empty field matches anything.
func (b *Bundle) Select(kind, component, control string) []Item {
	var matched []Item
	for _, item := range b.Items {
		if kind != "" && !strings.EqualFold(item.Kind, kind) {
			continue
		}
		if component != "" && !matchComponent(item.Component, component) {
			continue
		}
		if control != "" && !hasToken(item.Controls, control) {
			continue
		}
		matched = append(matched, item)
	}
	return matched
}

func matchComponent(recorded, wanted string) bool {
	if recorded == "" || wanted == "" {
		return false
	}
	return strings.EqualFold(recorded, wanted)
}

func hasToken(values []string, wanted string) bool {
	for _, value := range values {
		if strings.EqualFold(strings.TrimSpace(value), wanted) {
			return true
		}
	}
	return false
}

// Components lists the distinct component references in the bundle.
func (b *Bundle) Components() []string {
	seen := map[string]struct{}{}
	var out []string
	for _, item := range b.Items {
		if item.Component == "" {
			continue
		}
		if _, ok := seen[item.Component]; ok {
			continue
		}
		seen[item.Component] = struct{}{}
		out = append(out, item.Component)
	}
	sort.Strings(out)
	return out
}

// Summary is a compact description of what a bundle contains, used by CLI
// output and by federation summaries.
type Summary struct {
	Items          int            `json:"items"`
	ByKind         map[string]int `json:"by_kind,omitempty"`
	ByOutcome      map[string]int `json:"by_outcome,omitempty"`
	ByTrust        map[string]int `json:"by_trust,omitempty"`
	Local          int            `json:"local"`
	IntegrityOK    int            `json:"integrity_verified"`
	IntegrityBad   int            `json:"integrity_failed"`
	PayloadMissing int            `json:"payload_missing"`
}

// Summarize counts items by kind, outcome and trust, and reports how much of
// the bundle can actually be re-verified from this machine.
func (b *Bundle) Summarize() Summary {
	summary := Summary{Items: len(b.Items), ByKind: map[string]int{}, ByOutcome: map[string]int{}, ByTrust: map[string]int{}}
	for _, item := range b.Items {
		summary.ByKind[item.Kind]++
		outcome := item.Outcome
		if outcome == "" {
			outcome = OutcomeInconclusive
		}
		summary.ByOutcome[outcome]++
		trust := item.Lineage.Trust
		if trust == "" {
			trust = "unspecified"
		}
		summary.ByTrust[trust]++
		if item.Local() {
			summary.Local++
		}
		switch integrity := item.Integrity(b.baseDir); integrity.Status {
		case IntegrityVerified:
			summary.IntegrityOK++
		case IntegrityAbsent:
			summary.PayloadMissing++
		default:
			summary.IntegrityBad++
		}
	}
	return summary
}

// Digest is the canonical hash of the bundle contents. Receipts record it so a
// later reviewer can detect that the evidence behind a decision was edited.
func (b *Bundle) Digest() (string, error) {
	return HashValue(b)
}

// unmarshal decodes a document after checking it against the canonicalization
// rules, so duplicate object keys are rejected instead of silently collapsed
// into whichever value a parser happens to keep.
func unmarshal(data []byte, target any, label string) error {
	if _, err := Canonical(data); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	if err := json.Unmarshal(data, target); err != nil {
		return fmt.Errorf("%s: %w", label, err)
	}
	return nil
}
