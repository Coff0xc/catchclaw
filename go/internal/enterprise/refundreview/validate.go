package refundreview

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

func decode(raw []byte) (Input, error) {
	var in Input
	if len(raw) > MaxInputBytes || !utf8.Valid(raw) || ingest.DecodeDocument(raw, &in) != nil {
		return Input{}, fmt.Errorf("expected one UTF-8 refund review up to 1 MiB")
	}
	// Keep the original wire numbers for the native money guards. A
	// canonicalizer can otherwise rewrite exponent or decimal spellings.
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var tree any
	if dec.Decode(&tree) != nil || !allowed("", tree, 0) || json.Unmarshal(raw, &in) != nil {
		return Input{}, fmt.Errorf("refund input requires exact field names, short references and integer amounts")
	}
	if in.Schema != InputSchema || in.Mode != "synthetic" || !ingest.EvidenceReference(in.RootTaskID) ||
		in.At.IsZero() || in.KnownAt.Before(in.At) || in.Exports == nil || len(in.Exports) > maxExports {
		return Input{}, fmt.Errorf("expected %s with one root task, ordered cutoffs and at most %d exports", InputSchema, maxExports)
	}
	encoded, err := json.Marshal(in.Policy)
	if err != nil {
		return Input{}, fmt.Errorf("invalid refund policy")
	}
	policy, err := ingest.ParsePolicy(encoded)
	if err != nil || !in.accepts(policy) {
		return Input{}, fmt.Errorf("refund policy requires one authorized synthetic scope and distinct sources")
	}
	in.Policy = policy
	return in, nil
}

func (in *Input) accepts(policy ingest.Policy) bool {
	if policy.TenantID != in.TenantID || policy.Region != in.Region || policy.Purpose != "risk_assessment" || policy.DataClass != "synthetic" ||
		policy.OutputDir == "." || policy.OutputDir == ".." || strings.Contains(policy.OutputDir, ":") || len(policy.VerificationReviewers) != 0 {
		return false
	}
	for _, o := range policy.CaseOwners {
		if o.Scope != in.Scope {
			return false
		}
	}
	formats := []string{ingest.DirectorySchema, ingest.TasksSchema, ingest.PermissionsSchema,
		ingest.BehaviorTasksSchema, ingest.BehaviorGrantsSchema, ingest.BehaviorInvocationsSchema, ingest.BehaviorLedgerSchema}
	ids, schemas, authorities := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, s := range policy.Sources {
		id, authority := strings.ToLower(s.ID), strings.ToLower(s.AuthorityRef)
		if authority == "" {
			authority = id
		}
		if s.Scope != in.Scope || !slices.Contains(formats, s.Schema) || schemas[s.Schema] || ids[id] || authorities[authority] {
			return false
		}
		ids[id], schemas[s.Schema], authorities[authority] = true, true, true
	}
	return true
}

var fieldName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// Restrict the browser profile to opaque identifiers and native refund
// events. Even a full input of maximum-sized amounts must sum exactly in a
// JavaScript integer. Arbitrary paths, free text and other operations are out.
func allowed(key string, v any, depth int) bool {
	if depth > 10 {
		return false
	}
	switch value := v.(type) {
	case map[string]any:
		for name, item := range value {
			if !fieldName.MatchString(name) || !allowed(name, item, depth+1) {
				return false
			}
		}
	case []any:
		if len(value) > maxRecords {
			return false
		}
		for _, item := range value {
			if !allowed(key, item, depth+1) {
				return false
			}
		}
	case string:
		switch key {
		case "schema":
			return len(value) <= 128 && strings.HasPrefix(value, "catchclaw.")
		case "operation":
			return value == "refund"
		case "at", "known_at", "started_at", "ended_at", "observed_at", "valid_from", "valid_until", "valid_to":
			_, err := time.Parse(time.RFC3339Nano, value)
			return err == nil
		default:
			return ingest.EvidenceReference(value)
		}
	case json.Number:
		n, err := strconv.ParseUint(string(value), 10, 53)
		return err == nil && (key != "amount_minor" || n <= ((1<<53)-1)/maxRecords)
	}
	return true
}
