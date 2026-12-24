package sharing

import (
	"encoding/json"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/catalog"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

func refs(items ...string) bool {
	for _, item := range items {
		if !ingest.EvidenceReference(item) {
			return false
		}
	}
	return true
}

func validWindow(w catalog.Window) bool {
	if w.ValidFrom.IsZero() || w.KnownAt.IsZero() || !w.ValidFrom.Before(w.ValidUntil) {
		return false
	}
	if w.RevokedAt.IsZero() {
		return w.RevocationKnownAt.IsZero()
	}
	return !w.RevokedAt.Before(w.ValidFrom) && !w.RevokedAt.After(w.ValidUntil) && !w.RevocationKnownAt.Before(w.RevokedAt)
}

func (t Target) validTarget() bool {
	for _, e := range []catalog.Endpoint{t.Asset, t.Actor, t.Service} {
		if !refs(e.SourceID, e.BindingID, e.ExternalRef) {
			return false
		}
	}
	return true
}

func (r Receipt) valid(role string) bool {
	if !refs(r.OperationRef, r.Evidence) || !r.validTarget() || r.At.IsZero() || r.KnownAt.Before(r.At) || r.DataClass != "synthetic" {
		return false
	}
	if role == "policy" || role == "approval" {
		if !r.ValidUntil.After(r.At) || r.AuditRef != "" || r.TransferRef != "" || r.ContentRef != "" {
			return false
		}
		if role == "approval" {
			return r.State == "approved" || r.State == "unapproved"
		}
		return r.State == "internal" || r.State == "external"
	}
	if !r.ValidUntil.IsZero() {
		return false
	}
	switch role {
	case "audit":
		return r.AuditRef == "" && r.TransferRef == "" && (r.State == "denied" && r.ContentRef == "" || r.State == "observed" && (r.ContentRef == "" || refs(r.ContentRef)))
	case "transfer":
		return r.TransferRef == "" && refs(r.AuditRef) && r.AuditRef != r.Evidence &&
			(r.State == "blocked" && r.ContentRef == "" || r.State == "confirmed" && refs(r.ContentRef))
	case "classification":
		return r.AuditRef == "" && refs(r.TransferRef, r.ContentRef) && r.TransferRef != r.Evidence &&
			slices.Contains([]string{"public", "internal", "confidential", "restricted"}, r.State)
	}
	return false
}

func decode(raw []byte) (Input, error) {
	var in Input
	if len(raw) > ingest.MaxInputBytes || !utf8.Valid(raw) || ingest.DecodeDocument(raw, &in) != nil {
		return Input{}, fmt.Errorf("expected one bounded UTF-8 sharing document")
	}
	wire, err := evidence.HashJSON(raw)
	typed, typedErr := evidence.HashValue(in)
	if err != nil || typedErr != nil || wire != typed || in.Schema != InputSchema || in.Mode != "synthetic" ||
		in.Registry.Scope != in.Scope || !in.At.Equal(in.Registry.At) || !in.KnownAt.Equal(in.Registry.KnownAt) {
		return Input{}, fmt.Errorf("expected %s with one synthetic scope, exact fields and matching cutoffs", InputSchema)
	}
	return in, nil
}

func (in *Input) validate() (map[string]catalog.Source, error) {
	if len(in.Reviews) == 0 || len(in.Reviews) > 512 || in.Sources == nil || len(in.Sources) > 64 || in.Receipts == nil || len(in.Receipts) > 8192 {
		return nil, fmt.Errorf("sharing collections missing or outside supported limits")
	}
	reviews, operations := map[string]bool{}, map[string]bool{}
	for i, r := range in.Reviews {
		if !refs(r.ID, r.AssetID, r.ActorID, r.ServiceID, r.AuthorizationRef, r.OperationRef) || !r.validTarget() || !validWindow(r.Window) ||
			(r.AllowedAudience != "internal" && r.AllowedAudience != "external") || reviews[r.ID] || operations[r.OperationRef] {
			return nil, fmt.Errorf("reviews[%d] requires a unique review and operation with scoped authorization", i)
		}
		reviews[r.ID], operations[r.OperationRef] = true, true
	}
	sources := map[string]catalog.Source{}
	for i, s := range in.Sources {
		if !refs(s.ID, s.Connector, s.Authority) || !validWindow(s.Window) || sources[s.ID].ID != "" || s.MaxAgeSeconds <= 0 || s.MaxAgeSeconds > 366*86400 ||
			!slices.Contains([]string{"policy", "approval", "audit", "transfer", "classification"}, s.Role) {
			return nil, fmt.Errorf("invalid or duplicate sources[%d]", i)
		}
		sources[s.ID] = s
	}
	for i, row := range in.Receipts {
		if row.Scope != in.Scope || !reviews[row.CaseID] || !row.valid(sources[row.SourceID].Role) {
			return nil, fmt.Errorf("receipts[%d] violates scope, role or identity", i)
		}
	}
	return sources, nil
}

// Resolve bindings through the same strict projection used by the workbench.
// An unrelated or hand-authored report cannot be supplied in its place.
func (in *Input) registry() (catalog.Report, error) {
	raw, err := json.Marshal(in.Registry)
	if err != nil {
		return catalog.Report{}, fmt.Errorf("invalid identity registry")
	}
	r, err := catalog.Evaluate(raw)
	if err != nil {
		return catalog.Report{}, fmt.Errorf("invalid identity registry")
	}
	return r, nil
}
