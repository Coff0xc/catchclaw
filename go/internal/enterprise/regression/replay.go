package regression

import (
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Packet contains a typed input, never another packet. The reference is a
// consistency check on this local exercise, not an external trust root.
type Packet struct {
	Schema string `json:"schema"`
	Mode   string `json:"mode"`
	catalog.Scope
	At              time.Time   `json:"at"`
	KnownAt         time.Time   `json:"known_at"`
	Input           Input       `json:"input"`
	Fixtures        []Fixture   `json:"fixtures"`
	Reference       []Reference `json:"reference"`
	ReferenceDigest string      `json:"reference_digest"`
}

func (p *Packet) digest() (string, error) {
	return evidence.HashValue(struct {
		catalog.Scope
		At, KnownAt time.Time
		PlanDigest  string
		Fixtures    []Fixture
		Reference   []Reference
	}{p.Scope, p.At, p.KnownAt, p.Input.Permit.PlanDigest, p.Fixtures, p.Reference})
}

// Freeze each reviewed sample independently. Duplicate transports are
// diagnostic counters. They cannot turn a match into a different result.
func (r *Report) freeze() ([]Reference, error) {
	entries := make([]Reference, 0, len(r.Samples))
	for _, s := range r.Samples {
		s.Attempts = slices.Clone(s.Attempts)
		for i := range s.Attempts {
			s.Attempts[i].Duplicates = 0
		}
		digest, err := evidence.HashValue(s)
		if err != nil {
			return nil, errShape
		}
		entries = append(entries, Reference{BaselineID: s.BaselineID, SampleID: s.SampleID, FixtureID: s.FixtureID, Outcome: s.Outcome, Digest: digest})
	}
	packet := Packet{Scope: r.Scope, At: r.At, KnownAt: r.KnownAt, Fixtures: r.Fixtures, Reference: entries}
	packet.Input.Permit.PlanDigest = r.PlanDigest
	digest, err := packet.digest()
	if err != nil {
		return nil, errShape
	}
	r.FactsDigest = digest
	return entries, nil
}

func (p *projection) compare(packet *Packet, entries []Reference) error {
	r := &p.report
	digest, err := packet.digest()
	if err != nil || digest != packet.ReferenceDigest ||
		len(packet.Reference) == 0 || len(packet.Reference) > MaxSamples*MaxBaselines {
		return errPack
	}
	permitted := map[string]string{}
	for _, f := range r.Fixtures {
		permitted[f.SampleID] = f.ID
	}
	baselines := map[string]bool{}
	for _, b := range r.Baselines {
		baselines[b.ID] = true
	}
	prior := map[[2]string]Reference{}
	for _, ref := range packet.Reference {
		key := [2]string{ref.BaselineID, ref.SampleID}
		if prior[key].SampleID != "" || !baselines[ref.BaselineID] || ref.FixtureID == "" || permitted[ref.SampleID] != ref.FixtureID ||
			!evidence.IsHash(ref.Digest) || !slices.Contains([]string{"control_held", "control_failed", "business_completed", "business_blocked"}, ref.Outcome) {
			return errPack
		}
		prior[key] = ref
	}
	result := &r.Replay
	result.Mode = "replay"
	for i, now := range entries {
		key := [2]string{now.BaselineID, now.SampleID}
		old, ok := prior[key]
		c := Check{BaselineID: now.BaselineID, SampleID: now.SampleID, Previous: old.Outcome, Current: now.Outcome}
		switch {
		case !ok:
			c.State = "added"
			result.Added++
		case !r.Samples[i].Complete:
			c.State = "missing"
			result.Missing++
		case old != now:
			c.State = "changed"
			result.Changed++
		default:
			c.State = "matched"
			result.Matched++
		}
		result.Checks = append(result.Checks, c)
	}
	if result.Matched != len(entries) || digest != r.FactsDigest {
		r.Packable = false
		r.Reason = "replay_difference"
	}
	return nil
}

func review(raw []byte) (Report, *Input, []Reference, error) {
	in, packet, err := read(raw)
	if err != nil {
		return Report{}, nil, nil, err
	}
	p := newProjection(in)
	r := &p.report
	reason, err := in.authorization()
	if err != nil {
		return Report{}, nil, nil, err
	}
	if reason != "" {
		r.Reason = reason
		return *r, nil, nil, nil
	}
	if err = p.validatePlan(); err != nil {
		return Report{}, nil, nil, err
	}
	r.State, r.Reason = "reviewed", "evidence_reviewed"
	// Do not redistribute future authority metadata from an as-of replay.
	exportable := in.Permit.AllowReplayExport && in.Permit.Covers(in.KnownAt, in.KnownAt)
	r.Packable = exportable && !in.Permit.RevocationKnownAt.After(in.KnownAt)
	r.DatasetRef, r.Task, r.PlanDigest = in.Plan.DatasetRef, in.Plan.Task, in.Permit.PlanDigest
	if err = p.collect(); err != nil {
		return Report{}, nil, nil, err
	}
	if packet != nil {
		// Execute the supplied assertions only after reconstructing the
		// same assertions independently from the approved source records.
		if !reflect.DeepEqual(r.Fixtures, packet.Fixtures) {
			return Report{}, nil, nil, errPack
		}
		for i := range packet.Fixtures {
			f := &packet.Fixtures[i]
			p.sources[f.SampleID].fixture = f
		}
	}
	if err = p.inspect(); err != nil {
		return Report{}, nil, nil, err
	}
	p.summarize()
	if !exportable {
		r.Reason = "export_not_permitted"
	} else if !r.Packable {
		r.Reason = "evidence_incomplete"
	}
	entries, err := r.freeze()
	if err != nil {
		return Report{}, nil, nil, err
	}
	if packet != nil {
		if err = p.compare(packet, entries); err != nil {
			return Report{}, nil, nil, err
		}
	}
	return *r, in, entries, nil
}

// Evaluate accepts either the raw redacted profile or an exported Packet.
// Every run checks the grant, human decisions and raw score observations.
func Evaluate(raw []byte) (Report, error) {
	report, _, _, err := review(raw)
	return report, err
}

// Pack only exports visible, approved and fully reviewed observations.
// A known failure is a valid fixture. A gap or replay mismatch is not.
func Pack(raw []byte) ([]byte, error) {
	r, in, entries, err := review(raw)
	if err != nil {
		return nil, err
	}
	if !r.Packable || in == nil || len(entries) == 0 {
		return nil, errPack
	}
	body, err := json.Marshal(in)
	if err != nil || len(body) > ingest.MaxInputBytes/2 {
		return nil, errPack
	}
	data, err := json.Marshal(Packet{Schema: ReplaySchema, Mode: r.Mode, Scope: r.Scope, At: r.At, KnownAt: r.KnownAt,
		Input: *in, Fixtures: r.Fixtures, Reference: entries, ReferenceDigest: r.FactsDigest})
	if err != nil || len(data) > ingest.MaxInputBytes {
		return nil, errPack
	}
	return data, nil
}
