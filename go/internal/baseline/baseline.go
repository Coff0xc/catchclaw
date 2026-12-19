package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/core"
)

const SnapshotVersion = 1

// Entry is a stable, timestamp-free identity for a finding stored in a snapshot.
type Entry struct {
	Fingerprint string        `json:"fingerprint"`
	Target      string        `json:"target"`
	Module      string        `json:"module"`
	Title       string        `json:"title"`
	Severity    core.Severity `json:"severity"`
	Confidence  string        `json:"confidence,omitempty"`
	FirstSeen   string        `json:"first_seen"`
	LastSeen    string        `json:"last_seen"`
}

type Snapshot struct {
	Version   int     `json:"version"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
	Entries   []Entry `json:"entries"`
}

// Diff is the comparison between a saved snapshot and a fresh scan.
type Diff struct {
	BaselineFile         string
	New                  []core.Finding
	Unchanged            []core.Finding
	Escalated            []core.Finding
	Resolved             []Entry
	NewFingerprints      []string
	ResolvedFingerprints []string
}

// Fingerprint identifies a finding by target, module and title only. Evidence,
// timestamps and severity are intentionally excluded so reruns stay stable.
func Fingerprint(f core.Finding) string {
	raw := strings.ToLower(strings.TrimSpace(f.Target)) + "|" +
		strings.ToLower(strings.TrimSpace(f.Module)) + "|" +
		strings.ToLower(strings.TrimSpace(f.Title))
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

func NewSnapshot() *Snapshot {
	now := time.Now().UTC().Format(time.RFC3339)
	return &Snapshot{Version: SnapshotVersion, CreatedAt: now, UpdatedAt: now, Entries: []Entry{}}
}

func Load(path string) (*Snapshot, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snapshot Snapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return nil, fmt.Errorf("parse baseline %s: %w", path, err)
	}
	if snapshot.Version > SnapshotVersion {
		return nil, fmt.Errorf("baseline %s uses unsupported version %d", path, snapshot.Version)
	}
	if snapshot.Version == 0 {
		snapshot.Version = SnapshotVersion
	}
	if snapshot.Entries == nil {
		snapshot.Entries = []Entry{}
	}
	return &snapshot, nil
}

func (s *Snapshot) Save(path string) error {
	if s.Version == 0 {
		s.Version = SnapshotVersion
	}
	if s.Entries == nil {
		s.Entries = []Entry{}
	}
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Compare diffs a snapshot against fresh scan results.
func Compare(snapshot *Snapshot, results []*core.ScanResult) *Diff {
	diff := &Diff{}
	previous := make(map[string]Entry)
	if snapshot != nil {
		for _, entry := range snapshot.Entries {
			previous[entry.Fingerprint] = entry
		}
	}
	observed := make(map[string]core.Finding)
	for _, result := range results {
		for _, finding := range result.Findings {
			fp := Fingerprint(finding)
			if existing, ok := observed[fp]; ok {
				observed[fp] = preferredFinding(existing, finding)
				continue
			}
			observed[fp] = finding
		}
	}
	fingerprints := make([]string, 0, len(observed))
	for fp := range observed {
		fingerprints = append(fingerprints, fp)
	}
	sort.Strings(fingerprints)
	for _, fp := range fingerprints {
		finding := observed[fp]
		prev, existed := previous[fp]
		if !existed {
			diff.New = append(diff.New, finding)
			diff.NewFingerprints = append(diff.NewFingerprints, fp)
			continue
		}
		if escalated(prev, finding) {
			diff.Escalated = append(diff.Escalated, finding)
		} else {
			diff.Unchanged = append(diff.Unchanged, finding)
		}
	}
	if snapshot != nil {
		for _, entry := range snapshot.Entries {
			if _, ok := observed[entry.Fingerprint]; !ok {
				diff.Resolved = append(diff.Resolved, entry)
				diff.ResolvedFingerprints = append(diff.ResolvedFingerprints, entry.Fingerprint)
			}
		}
	}
	sort.Strings(diff.NewFingerprints)
	sort.Strings(diff.ResolvedFingerprints)
	sort.Slice(diff.Resolved, func(i, j int) bool {
		return diff.Resolved[i].Fingerprint < diff.Resolved[j].Fingerprint
	})
	return diff
}

func escalated(prev Entry, current core.Finding) bool {
	if current.Severity > prev.Severity {
		return true
	}
	return prev.Confidence != core.ConfidenceConfirmed && current.Confidence == core.ConfidenceConfirmed
}

func preferredFinding(current, candidate core.Finding) core.Finding {
	if candidate.Severity > current.Severity {
		return candidate
	}
	if candidate.Severity < current.Severity {
		return current
	}
	if current.Confidence != core.ConfidenceConfirmed && candidate.Confidence == core.ConfidenceConfirmed {
		return candidate
	}
	return current
}

// DeltaFor returns a per-target summary suitable for embedding in a ScanResult.
func (d *Diff) DeltaFor(target string) *core.BaselineDelta {
	if d == nil {
		return nil
	}
	delta := &core.BaselineDelta{BaselineFile: d.BaselineFile}
	for _, finding := range d.New {
		if finding.Target == target {
			delta.New++
			delta.NewFingerprints = append(delta.NewFingerprints, Fingerprint(finding))
		}
	}
	for _, finding := range d.Unchanged {
		if finding.Target == target {
			delta.Unchanged++
		}
	}
	for _, finding := range d.Escalated {
		if finding.Target == target {
			delta.Escalated++
		}
	}
	for _, entry := range d.Resolved {
		if entry.Target == target {
			delta.Resolved++
			delta.ResolvedFingerprints = append(delta.ResolvedFingerprints, entry.Fingerprint)
		}
	}
	sort.Strings(delta.NewFingerprints)
	sort.Strings(delta.ResolvedFingerprints)
	return delta
}

// Update merges fresh results into a snapshot, preserving first_seen for
// findings that were already present and dropping findings that resolved.
func Update(previous *Snapshot, results []*core.ScanResult) *Snapshot {
	now := time.Now().UTC().Format(time.RFC3339)
	next := NewSnapshot()
	if previous != nil && previous.CreatedAt != "" {
		next.CreatedAt = previous.CreatedAt
	}
	next.UpdatedAt = now
	existing := make(map[string]Entry)
	if previous != nil {
		for _, entry := range previous.Entries {
			existing[entry.Fingerprint] = entry
		}
	}
	observed := make(map[string]core.Finding)
	for _, result := range results {
		for _, finding := range result.Findings {
			fp := Fingerprint(finding)
			if existing, ok := observed[fp]; ok {
				observed[fp] = preferredFinding(existing, finding)
				continue
			}
			observed[fp] = finding
		}
	}
	fingerprints := make([]string, 0, len(observed))
	for fp := range observed {
		fingerprints = append(fingerprints, fp)
	}
	sort.Strings(fingerprints)
	for _, fp := range fingerprints {
		finding := observed[fp]
		entry := Entry{
			Fingerprint: fp,
			Target:      finding.Target,
			Module:      finding.Module,
			Title:       finding.Title,
			Severity:    finding.Severity,
			Confidence:  finding.Confidence,
			FirstSeen:   now,
			LastSeen:    now,
		}
		if prev, ok := existing[fp]; ok {
			entry.FirstSeen = prev.FirstSeen
		}
		next.Entries = append(next.Entries, entry)
	}
	sort.Slice(next.Entries, func(i, j int) bool {
		return next.Entries[i].Fingerprint < next.Entries[j].Fingerprint
	})
	return next
}

// LoadOptional returns an empty snapshot when the file does not exist yet.
func LoadOptional(path string) (*Snapshot, error) {
	snapshot, err := Load(path)
	if err == nil {
		return snapshot, nil
	}
	if errors.Is(err, os.ErrNotExist) {
		return NewSnapshot(), nil
	}
	return nil, err
}
