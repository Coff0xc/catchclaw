package disclosure

import (
	"encoding/json"
	"reflect"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/profilereview"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type receipt struct {
	Index            int  `json:"receipt_index"`
	SourceDifference bool `json:"source_difference"`
}

type replayLimit struct {
	Check   string   `json:"check"`
	Missing []string `json:"missing"`
}

func limits() []replayLimit {
	return []replayLimit{
		{"verify_signature", []string{"signed_profile", "approved_public_key"}},
		{"verify_evidence", []string{"signed_profile", "evidence_bundle"}},
		{"replay_claims", []string{"approved_plan", "evidence_bundle"}},
		{"replay_decision", []string{"signed_profile", "approved_plan", "evidence_bundle"}},
		{"compare_semantics", []string{"semantic_snapshot", "replayed_claims"}},
	}
}

// This is a closed projection, never a filtered copy of a source object.
// A false difference flag says nothing about whether a release passed.
type summary struct {
	Schema           string        `json:"schema"`
	Reference        string        `json:"archive_reference"`
	SourceDifference bool          `json:"source_difference"`
	Receipts         []receipt     `json:"receipts"`
	Limits           []replayLimit `json:"replay_limits"`
}

func project(ref string, r profilereview.Result) (files, error) {
	if r.State != profilereview.Reproduced && r.State != profilereview.Different {
		return nil, errMaterial
	}
	s := summary{Schema: summarySchema, Reference: ref, SourceDifference: r.State == profilereview.Different, Limits: limits()}
	for _, claim := range r.Claims {
		s.Receipts = append(s.Receipts, receipt{claim.Index, len(claim.Differences) > 0})
	}
	raw, err := json.Marshal(s)
	if err != nil || !validSummary(ref, raw) {
		return nil, errMaterial
	}
	return files{"summary.json": raw}, nil
}

func validSummary(ref string, raw []byte) bool {
	var s summary
	if !document(raw, &s) || s.Schema != summarySchema || s.Reference != ref || !reflect.DeepEqual(s.Limits, limits()) ||
		len(s.Receipts) == 0 || len(s.Receipts) > 256 {
		return false
	}
	for i, r := range s.Receipts {
		if r.Index != i+1 || r.SourceDifference && !s.SourceDifference {
			return false
		}
	}
	return true
}

// Recheck the exact in-memory bytes to be delivered against the original
// manifest accepted by the operator, even after the source was replayed.
func (f files) original(dir string, s Scope) (files, error) {
	var m struct {
		Schema   string `json:"schema"`
		Mode     string `json:"mode"`
		Profile  string `json:"profile_sha256"`
		Bundle   string `json:"evidence_sha256"`
		Snapshot string `json:"semantics_sha256,omitempty"`
	}
	b, err := f.read(dir, s.Fields)
	if err != nil || evidence.HashBytes(b["manifest.json"]) != s.Manifest || !document(b["manifest.json"], &m) ||
		m.Schema != profilereview.ManifestSchema || m.Mode != "synthetic" ||
		evidence.HashBytes(b["profile.json"]) != m.Profile || evidence.HashBytes(b["evidence.json"]) != m.Bundle {
		return nil, errMaterial
	}
	if raw, present := b["semantics.json"]; present != (m.Snapshot != "") || present && evidence.HashBytes(raw) != m.Snapshot {
		return nil, errMaterial
	}
	return b, nil
}
