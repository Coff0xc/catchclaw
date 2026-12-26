package handoff

import (
	"bytes"
	"encoding/json"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Canonical equality rejects duplicate keys, aliases, missing mandatory
// fields and null values silently flattened by the Go JSON decoder.
func decode(raw []byte) (Input, error) {
	if len(raw) == 0 || len(raw) > MaxInput || !utf8.Valid(raw) || !json.Valid(raw) ||
		bytes.Count(raw, []byte("{")) > 1024 || bytes.Count(raw, []byte("[")) > 256 || bytes.Count(raw, []byte(",")) > 10000 {
		return Input{}, ErrInput
	}
	var in Input
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&in) != nil || in.Schema != InputSchema || in.Mode != "synthetic" {
		return Input{}, ErrInput
	}
	actual, err := evidence.HashJSON(raw)
	typed, e := evidence.HashValue(in)
	if err != nil || e != nil || actual != typed || !in.valid() {
		return Input{}, ErrInput
	}
	return in, nil
}

func (v Input) valid() bool {
	f := v.Frozen
	digest, err := evidence.HashValue(f)
	if err != nil || digest != v.FrozenDigest || v.Scope != f.Scope || v.At != f.At || v.KnownAt != f.KnownAt {
		return false
	}
	// A digest submitted three times is not independent truth. Enforce the
	// compiled synthetic register even if both result exports were relabeled.
	for _, profile := range []string{"default", "unknown-origin", "unknown-version"} {
		trusted, err := evidence.HashValue(frozen(profile))
		if err == nil && digest == trusted {
			receipts := map[string]delivery{}
			return v.Existing.valid(v, Existing, f.ExistingActor, receipts) &&
				v.CatchClaw.valid(v, Product, f.CatchClawActor, receipts)
		}
	}
	return false
}

type delivery struct {
	flow, pair, subject string
	attempt             int
}

func (e Export) valid(v Input, flow, actor string, receipts map[string]delivery) bool {
	if e.Scope != v.Scope || e.FrozenDigest != v.FrozenDigest || e.ActorRef != actor || e.Flow != flow ||
		e.Runs == nil || len(e.Runs) > 4 || e.Onboarding != nil && (*e.Onboarding < 0 || *e.Onboarding > 100000) {
		return false
	}
	slots := map[string]Case{}
	starts := map[string]time.Time{}
	for _, r := range v.Frozen.Rounds {
		for _, c := range r.Cases {
			slots[c.PairID] = c
			starts[c.PairID] = replayStart(r, c, flow)
		}
	}
	for _, run := range e.Runs {
		c, ok := slots[run.PairID]
		if !ok || run.StartedAt != starts[c.PairID] || !ingest.EvidenceReference(run.MappingRef) ||
			run.Rows == nil || len(run.Rows) > len(c.Labels)*2 || !run.Work.valid() {
			return false
		}
		delete(slots, run.PairID)
		end := run.StartedAt.Add(time.Duration(c.WindowSeconds) * time.Second)
		for _, entry := range run.Rows {
			if !entry.boundTo(c) || entry.Attempts == nil || len(entry.Attempts) > 8 {
				return false
			}
			previous := run.StartedAt
			for index, a := range entry.Attempts {
				if !a.valid(previous, end, v.Frozen.VerifierRef) || index+1 < len(entry.Attempts) && a.Status != "returned" {
					return false
				}
				if a.ReceiptRef != "" {
					id := delivery{flow, c.PairID, entry.DeploymentID, index}
					if prior, ok := receipts[a.ReceiptRef]; ok && prior != id {
						return false
					}
					receipts[a.ReceiptRef] = id
				}
				previous = a.ReviewedAt
			}
		}
	}
	return true
}

func (e Entry) boundTo(c Case) bool {
	for _, l := range c.Labels {
		if e.DeploymentID == l.DeploymentID && e.BindingID == l.BindingID && e.Revision == l.Revision {
			return true
		}
	}
	return false
}

func (w *Work) valid() bool {
	if w == nil {
		return true
	}
	for _, n := range []int{w.Investigation, w.Review, w.Supplement, w.FalsePositive, w.Maintenance} {
		if n < 0 || n > 1440 {
			return false
		}
	}
	return true
}

func (a Attempt) valid(previous, end time.Time, verifier string) bool {
	switch a.Status {
	case "accepted", "returned":
		if a.ReviewedAt.IsZero() || a.VerifierRef != verifier {
			return false
		}
	case "waiting", "cancelled":
		if !a.ReviewedAt.IsZero() || a.VerifierRef != "" {
			return false
		}
	default:
		return false
	}
	switch a.Decision {
	case "", "risk", "clear", "unknown":
	default:
		return false
	}
	switch a.Action {
	case "", "repair", "monitor", "verify":
	default:
		return false
	}
	switch a.Gap {
	case "", "none", "receipt", "version":
	default:
		return false
	}
	for _, ref := range []string{a.OwnerRef, a.EvidenceRef, a.ReceiptRef} {
		if ref != "" && !ingest.EvidenceReference(ref) {
			return false
		}
	}
	if a.ReceivedAt.IsZero() && a.ReceiptRef != "" {
		return false
	}
	missing := false
	last := previous
	for _, t := range []time.Time{a.TakenAt, a.CollectedAt, a.DecidedAt, a.ReceivedAt, a.ReviewedAt} {
		if t.IsZero() {
			missing = true
			continue
		}
		if missing || t.Location() != time.UTC || t.Nanosecond() != 0 || t.Before(last) || t.After(end) {
			return false
		}
		last = t
	}
	return a.ReceivedAt.IsZero() || a.ReceivedAt.After(previous)
}
