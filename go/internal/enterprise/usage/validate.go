package usage

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

// Even 4096 distinct lines at the maximum amount fit within 2^53 - 1.
// The same bound holds for the signed difference from a nonnegative baseline.
const (
	maxAmount    int64 = 1_000_000_000_000
	maxQuantity  int64 = 1_000_000_000
	maxBudget          = MaxAttempts * maxAmount
	maxIncidents       = 128
	maxWindow          = 31 * 24 * time.Hour
	ppm          int64 = 1_000_000
)

func refs(keys ...string) bool {
	for _, k := range keys {
		if !ingest.EvidenceReference(k) {
			return false
		}
	}
	return true
}

func stamp(times ...time.Time) bool {
	for _, t := range times {
		if t.IsZero() || t.Location() != time.UTC || t.Nanosecond()%int(time.Millisecond) != 0 {
			return false
		}
	}
	return true
}

func currency(s string) bool {
	return s == "USD" || s == "EUR" || s == "CNY" || s == "JPY"
}

func decode(raw []byte) (Input, error) {
	var in Input
	// Empty objects can expand into large typed rows before the array
	// limits run. Bound allocation first. No accepted identifier or value
	// can contain these separators, and the largest row has 13 fields.
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) ||
		bytes.Count(raw, []byte("{")) > MaxEvents+512 ||
		bytes.Count(raw, []byte("[")) > MaxTasks+64 ||
		bytes.Count(raw, []byte(",")) > 16*MaxEvents+8*MaxAttempts {
		return Input{}, errors.New("usage input exceeds wire limits")
	}
	// Decode integers directly from the wire before canonicalization so a
	// decimal or exponent cannot be normalized into an accepted integer.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil || !json.Valid(raw) {
		return Input{}, errors.New("expected one bounded UTF-8 usage input with integer amounts")
	}
	if err := in.validate(); err != nil {
		return Input{}, err
	}
	wire, we := evidence.HashJSON(raw)
	typed, te := evidence.HashValue(in)
	if we != nil || te != nil || wire != typed {
		return Input{}, errors.New("use exact usage fields without duplicate keys, free text or omitted quantities")
	}
	return in, nil
}

func (in *Input) validate() error {
	if in.Schema != InputSchema || in.Mode != "synthetic" || !refs(in.TenantID, in.Region, in.Environment) || !currency(in.Currency) ||
		!stamp(in.At, in.KnownAt, in.WindowStart, in.WindowEnd) || !in.WindowStart.Before(in.WindowEnd) || in.At.Before(in.WindowEnd) ||
		in.KnownAt.Before(in.At) || in.At.Sub(in.WindowStart) > maxWindow {
		return errors.New("expected one synthetic usage scope, currency and ordered UTC millisecond cutoffs")
	}
	if in.Sources == nil || len(in.Sources) > 6 || len(in.Tasks) == 0 || len(in.Tasks) > MaxTasks ||
		in.Calls == nil || in.Meters == nil || in.Bills == nil || in.Incidents == nil || in.Isolations == nil || in.Recoveries == nil ||
		len(in.Calls)+len(in.Meters)+len(in.Bills)+len(in.Incidents)+len(in.Isolations)+len(in.Recoveries) > MaxEvents {
		return errors.New("usage arrays missing or outside the task, source or event limits")
	}
	if !in.PreviousPolicy.valid() || !in.CurrentPolicy.valid() ||
		in.PreviousPolicy.Version == in.CurrentPolicy.Version && !maps.Equal(in.PreviousPolicy.Limits, in.CurrentPolicy.Limits) {
		return errors.New("expected versioned usage policies with distinct revisions for changed limits")
	}
	return nil
}

func (in *Input) permits(w catalog.Window) bool {
	if !stamp(w.ValidFrom, w.ValidUntil, w.KnownAt) || w.KnownAt.After(in.WindowStart) ||
		!w.Covers(in.WindowStart, in.KnownAt) || !w.Covers(in.At, in.KnownAt) {
		return false
	}
	if w.RevokedAt.IsZero() {
		return w.RevocationKnownAt.IsZero()
	}
	return stamp(w.RevokedAt, w.RevocationKnownAt) && !w.RevokedAt.Before(w.ValidFrom) && !w.RevokedAt.After(w.ValidUntil) &&
		!w.RevocationKnownAt.Before(w.RevokedAt)
}

func (p *projection) declarations() error {
	in, grant := p.in, p.in.Permit
	ids := map[string]bool{strings.ToLower(grant.Endpoint.SourceID): true}
	authorities := map[string]bool{strings.ToLower(grant.AuthorityRef): true, strings.ToLower(grant.InventoryAuthority): true}
	slices.SortFunc(in.Sources, func(a, b Source) int { return strings.Compare(a.Role, b.Role) })
	for _, s := range in.Sources {
		id, issuer := strings.ToLower(s.ID), strings.ToLower(s.AuthorityRef)
		if !slices.Contains([]string{"runtime", "meter", "billing", "outage", "isolation", "recovery"}, s.Role) || p.roles[s.Role].ID != "" ||
			!refs(s.ID, s.AuthorityRef, s.EvidenceRef, s.Version) || ids[id] || authorities[issuer] || !p.reserve(s.EvidenceRef) ||
			s.Scope != in.Scope || s.DeploymentID != grant.DeploymentID || s.BindingID != grant.Endpoint.BindingID || s.Revision != grant.Revision ||
			!s.WindowStart.Equal(in.WindowStart) || !s.WindowEnd.Equal(in.WindowEnd) || !stamp(s.KnownAt, s.WindowStart, s.WindowEnd) {
			return errors.New("source roles require independent authorities and matching deployment, revision, scope and interval")
		}
		ids[id], authorities[issuer] = true, true
		p.roles[s.Role] = s
		if !s.KnownAt.After(in.KnownAt) {
			p.report.Sources = append(p.report.Sources, s)
		}
	}
	taskIDs, operations := map[string]bool{}, map[string]bool{}
	slices.SortFunc(in.Tasks, func(a, b Task) int { return strings.Compare(a.TaskID, b.TaskID) })
	for _, t := range in.Tasks {
		if !refs(t.TaskID, t.OperationID, t.ModelRef, t.EvidenceRef, t.BaselineRef) || taskIDs[t.TaskID] || operations[t.OperationID] ||
			!p.reserve(t.EvidenceRef, t.BaselineRef) || t.BaselineMicros < 0 || t.BaselineMicros > maxBudget ||
			len(t.AttemptIDs) == 0 || len(p.expected)+len(t.AttemptIDs) > MaxAttempts {
			return errors.New("invalid task manifest, baseline or total attempt count")
		}
		taskIDs[t.TaskID], operations[t.OperationID] = true, true
		for _, id := range t.AttemptIDs {
			if !refs(id) || p.expected[id].TaskID != "" {
				return errors.New("missing or reused attempt identity")
			}
			p.expected[id] = Attempt{TaskID: t.TaskID, OperationID: t.OperationID, AttemptID: id, ModelRef: t.ModelRef}
		}
	}
	return nil
}

func (p *projection) reserve(keys ...string) bool {
	for _, key := range keys {
		if p.reserved[key] {
			return false
		}
		p.reserved[key] = true
	}
	return true
}
