package crmreview

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/remediation"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/risk"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

var (
	keyPattern        = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	schemaPattern     = regexp.MustCompile(`^catchclaw\.[a-z0-9-]+/v1$`)
	identifierPattern = regexp.MustCompile(`^((account|team|crm|agent|reviewer|executor|synthetic):)?[A-Za-z0-9][A-Za-z0-9_-]{0,95}$`)
	probePattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}/[A-Za-z0-9_-]{1,64}/(read|update)/(not_applicable|valid|absent|expired|late|wrong_object)$`)
	sourceSchemas     = map[string]string{
		"directory": ingest.DirectorySchema, "approved-tasks": ingest.TasksSchema, "effective-permissions": ingest.PermissionsSchema,
		"tool-calls": ingest.ToolCallsSchema, "approvals": ingest.ApprovalsSchema, "business-outcomes": ingest.BusinessSchema,
		// The existing CLI policy registers this route. No acceptance report can be
		// submitted as an input to a calculation that must produce its own result.
		"acceptance": ingest.ReportSchema,
	}
)

func decode(raw []byte) (Input, error) {
	var in Input
	if len(raw) > MaxInputBytes || !utf8.Valid(raw) {
		return Input{}, errors.New("expected one strict UTF-8 CRM review bundle up to 1 MiB")
	}
	// The standard JSON decoder matches struct fields case-insensitively.
	// Check the original names, including nested exports, before interpretation.
	var tree any
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	if d.Decode(&tree) != nil || !safeValues("", tree, 0) || ingest.DecodeDocument(raw, &in) != nil {
		return Input{}, errors.New("CRM review requires exact field names, UTC times and synthetic references")
	}
	if in.Schema != InputSchema || in.Mode != "synthetic" || len(in.Exports) == 0 || len(in.Exports) > maxExports ||
		in.Scope != (risk.Scope{TenantID: "demo-eu", Region: "eu-demo", Environment: "prod-sim", Connector: "crm-shared"}) ||
		in.Change.Scope != in.Scope || in.Template.Scope != in.Scope {
		return Input{}, errors.New("expected a bounded synthetic CRM bundle in the registered demo scope")
	}
	if in.BaselineAt.IsZero() || !in.Change.ExecutedAt.After(in.BaselineAt) || in.Change.ExecutedAt.After(in.VerifyAt) ||
		in.VerifyAt.After(in.At) || in.At.After(in.KnownAt) || !in.VerifyAt.Before(in.Template.ReviewExpiresAt) {
		return Input{}, errors.New("CRM cutoffs or change window are inconsistent")
	}
	if in.Review != nil && (in.Review.At.Before(in.VerifyAt) || in.Review.At.After(in.At) || !in.Review.At.Before(in.Template.ReviewExpiresAt) ||
		!evidence.IsHash(in.Review.EvidenceRef) || !evidence.IsHash(in.Review.VerificationRef) || in.Review.ReviewerRef == "") {
		return Input{}, errors.New("a synthetic review requires a reviewer, record, evidence reference and bounded review time")
	}
	data, err := json.Marshal(in.Template)
	if err != nil {
		return Input{}, errors.New("invalid CRM template")
	}
	if _, err := remediation.ParseTemplate(data); err != nil {
		return Input{}, errors.New("invalid CRM binding template")
	}
	return in, nil
}

func safeValues(key string, v any, depth int) bool {
	if depth > 12 {
		return false
	}
	switch x := v.(type) {
	case map[string]any:
		for name, item := range x {
			if name == "output_dir" || name == "report" || (!keyPattern.MatchString(name) && name != "gen_ai.operation.name" && name != "gen_ai.tool.call.id") || !safeValues(name, item, depth+1) {
				return false
			}
		}
	case []any:
		if len(x) > maxRecords {
			return false
		}
		for _, item := range x {
			if !safeValues(key, item, depth+1) {
				return false
			}
		}
	case string:
		switch key {
		case "schema":
			return len(x) < 128 && schemaPattern.MatchString(x)
		case "correlation_id":
			return probePattern.MatchString(x)
		case "operation":
			return x == "read" || x == "update"
		case "resource":
			return x == "crm:account"
		case "plan_ref", "verification_ref", "evidence_ref", "case_ref":
			return evidence.IsHash(x)
		}
		if key == "at" || key == "valid_to" || key == "valid_from" || key == "valid_until" || strings.HasSuffix(key, "_at") {
			t, err := time.Parse(time.RFC3339Nano, x)
			return err == nil && !t.IsZero() && strings.HasSuffix(x, "Z")
		}
		return identifierPattern.MatchString(x)
	case json.Number:
		n, err := x.Int64()
		return (key == "total" || key == "number") && err == nil && n > 0 && n <= maxRecords
	case bool:
		return key == "approval_required"
	default:
		return false
	}
	return true
}

func (in Input) query(at time.Time) inventory.Query {
	return inventory.Query{TenantID: in.Scope.TenantID, Region: in.Scope.Region, At: at, Scope: ingest.Scope{
		Environment: in.Scope.Environment, Connector: in.Scope.Connector,
	}}
}

func (in Input) policy() (ingest.Policy, error) {
	var p ingest.Policy
	invalid := errors.New("expected the scoped synthetic CRM policy with separate registered sources")
	if ingest.DecodeDocument(in.Policy, &p) != nil {
		return p, invalid
	}
	// ParsePolicy requires this CLI-only field. It is never accepted from the
	// document or passed to a storage API.
	p.OutputDir = "in-memory"
	b, err := json.Marshal(p)
	if err != nil {
		return p, invalid
	}
	p, err = ingest.ParsePolicy(b)
	scope := in.query(in.At).Scope
	if err != nil || p.TenantID != in.Scope.TenantID || p.Region != in.Scope.Region || p.Purpose != "risk_assessment" || p.DataClass != "synthetic" ||
		len(p.CaseOwners) != 1 || p.CaseOwnerFor(scope) != "team:crm-connectors" || len(p.VerificationReviewers) > 1 {
		return p, invalid
	}
	if len(p.VerificationReviewers) > 0 && p.ReviewerFor(scope) != "reviewer:crm-independent" {
		return p, invalid
	}
	seen := map[string]bool{}
	for _, src := range p.Sources {
		authority := strings.ToLower(src.AuthorityRef)
		if authority == "" {
			authority = src.ID
		}
		if src.Scope != scope || sourceSchemas[src.ID] != src.Schema || seen[authority] ||
			strings.EqualFold(authority, in.Change.ExecutorRef) || strings.EqualFold(authority, p.ReviewerFor(scope)) {
			return p, invalid
		}
		seen[authority] = true
	}
	return p, nil
}

type sourceProof struct {
	RunID       string    `json:"run_id"`
	Digest      string    `json:"input_digest"`
	AvailableAt time.Time `json:"available_at"`
}

type batch struct {
	ingest.Batch
	proof sourceProof
}

type material struct {
	policy ingest.Policy
	all    []batch
}

func (m material) known(at time.Time) ([]ingest.Batch, []sourceProof) {
	var batches []ingest.Batch
	var refs []sourceProof
	for _, b := range m.all {
		if !b.proof.AvailableAt.After(at) {
			batches = append(batches, b.Batch)
			refs = append(refs, b.proof)
		}
	}
	return batches, refs
}

func (in Input) normalize() (material, error) {
	p, err := in.policy()
	if err != nil {
		return material{}, err
	}
	m := material{policy: p}
	runs := map[string]sourceProof{}
	observations := map[string]ingest.Observation{}
	total := 0
	for i, x := range in.Exports {
		var header struct {
			ID   string            `json:"source_id"`
			Rows []json.RawMessage `json:"records"`
		}
		if json.Unmarshal(x.Document, &header) != nil || header.Rows == nil || header.ID == "acceptance" {
			return material{}, fmt.Errorf("exports[%d] requires a registered CRM source and records", i)
		}
		total += len(header.Rows)
		if total > maxRecords {
			return material{}, fmt.Errorf("at most %d CRM records are allowed", maxRecords)
		}
		route, err := p.Authorize(header.ID, in.Scope.Region)
		if err != nil {
			return material{}, fmt.Errorf("exports[%d] source not registered", i)
		}
		b, err := ingest.Normalize(route, x.Document, x.AvailableAt)
		if err != nil || b.Run.StartedAt == nil || b.Run.EndedAt == nil || b.Run.EndedAt.After(in.At) ||
			b.Run.EndedAt.After(x.AvailableAt) || x.AvailableAt.After(in.KnownAt) {
			return material{}, fmt.Errorf("exports[%d] contract, scope or availability time is invalid", i)
		}
		proof := sourceProof{b.Run.RunID, b.Run.InputDigest, x.AvailableAt}
		if old, ok := runs[proof.RunID]; ok {
			if old != proof {
				return material{}, fmt.Errorf("exports[%d] reuses a run with different facts or availability", i)
			}
			continue
		}
		for _, o := range b.Observations {
			if o.ObservedAt == nil || o.ObservedAt.After(*b.Run.EndedAt) {
				return material{}, fmt.Errorf("exports[%d] requires observation times within the collection cutoff", i)
			}
			if old, ok := observations[o.ID]; ok && (!bytes.Equal(old.Facts, o.Facts) || !old.ObservedAt.Equal(*o.ObservedAt)) {
				return material{}, fmt.Errorf("exports[%d] conflicts with a previous observation in this revision", i)
			}
			observations[o.ID] = o
		}
		runs[proof.RunID] = proof
		m.all = append(m.all, batch{b, proof})
	}
	slices.SortFunc(m.all, func(a, b batch) int { return cmp.Compare(a.Run.RunID, b.Run.RunID) })
	return m, nil
}
