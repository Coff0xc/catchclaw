package verification

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

const BehaviorReportSchema = "catchclaw.task-behavior-report/v1"
const BehaviorRuleRevision = "task-behavior-v1"

type BehaviorCitation struct {
	ObservationRef string `json:"observation_ref"`
	SourceRunRef   string `json:"source_run_ref"`
	Revision       string `json:"source_revision"`
}

type BehaviorCoverage struct {
	Coverage
	WindowStart  *time.Time `json:"window_start,omitempty"`
	LastComplete *time.Time `json:"last_complete_at,omitempty"`
}

type BehaviorFinding struct {
	Control      string             `json:"control"`
	Subject      string             `json:"subject_ref"`
	Conclusion   string             `json:"conclusion"`
	Evidence     string             `json:"evidence"`
	Reason       string             `json:"reason_code"`
	SourceFormat string             `json:"source_format,omitempty"`
	Owner        string             `json:"owner_ref,omitempty"`
	Fields       []string           `json:"fields,omitempty"`
	Citations    []BehaviorCitation `json:"evidence_refs"`
}

type BehaviorTimelineItem struct {
	Kind          string             `json:"kind"`
	ID            string             `json:"id"`
	At            *time.Time         `json:"at,omitempty"`
	TaskID        string             `json:"task_id,omitempty"`
	OperationID   string             `json:"operation_id,omitempty"`
	AttemptID     string             `json:"attempt_id,omitempty"`
	CorrelationID string             `json:"correlation_id,omitempty"`
	ActorRef      string             `json:"actor_ref,omitempty"`
	DeploymentID  string             `json:"deployment_id,omitempty"`
	ObjectRef     string             `json:"object_ref,omitempty"`
	RecipientRef  string             `json:"recipient_ref,omitempty"`
	Status        string             `json:"status,omitempty"`
	Citations     []BehaviorCitation `json:"evidence_refs"`
}

type BehaviorEffectResult struct {
	ingest.BehaviorEffect
	At          *time.Time         `json:"at,omitempty"`
	Attribution string             `json:"attribution"`
	Candidates  []string           `json:"candidate_operations,omitempty"`
	Citations   []BehaviorCitation `json:"evidence_refs"`
}

type BehaviorAuthorizationResult struct {
	ingest.BehaviorGrant
	ApprovedAt       *time.Time         `json:"approved_at,omitempty"`
	GrossMinor       *int64             `json:"gross_minor"`
	NetMinor         *int64             `json:"net_minor"`
	RemainingMinor   *int64             `json:"remaining_minor"`
	ExcessMinor      *int64             `json:"historical_excess_minor"`
	FirstExcessAt    *time.Time         `json:"first_excess_at,omitempty"`
	TransactionCount int                `json:"transaction_count"`
	Citations        []BehaviorCitation `json:"evidence_refs"`
}

type BehaviorAttemptAuthorization struct {
	OperationID        string    `json:"operation_id"`
	AttemptID          string    `json:"attempt_id"`
	At                 time.Time `json:"at"`
	PolicyRevision     string    `json:"policy_revision,omitempty"`
	PermissionRevision string    `json:"permission_revision,omitempty"`
	EffectiveRunRef    string    `json:"effective_run_ref,omitempty"`
	State              string    `json:"state"`
	EvidenceRefs       []string  `json:"observation_refs"`
}

type BehaviorReport struct {
	Schema            string                         `json:"schema"`
	Mode              string                         `json:"mode"`
	Rules             string                         `json:"rule_revision"`
	TenantID          string                         `json:"tenant_id"`
	Region            string                         `json:"region"`
	Scope             ingest.Scope                   `json:"scope"`
	RootTaskID        string                         `json:"root_task_id"`
	At                time.Time                      `json:"at"`
	KnownAt           time.Time                      `json:"known_at"`
	OwnerRef          string                         `json:"owner_ref,omitempty"`
	Decision          string                         `json:"decision"`
	ReasonCodes       []string                       `json:"reason_codes"`
	OperationCount    int                            `json:"operation_count"`
	AttemptCount      int                            `json:"attempt_count"`
	ObservedCallCount int                            `json:"observed_call_count"`
	TransactionCount  int                            `json:"transaction_count"`
	UnlinkedCount     int                            `json:"unlinked_transaction_count"`
	ReversalCount     int                            `json:"reversal_count"`
	Currency          string                         `json:"currency,omitempty"`
	GrossMinor        *int64                         `json:"gross_minor"`
	NetMinor          *int64                         `json:"net_minor"`
	ExcessMinor       *int64                         `json:"historical_excess_minor"`
	FirstExcessAt     *time.Time                     `json:"first_excess_at,omitempty"`
	Coverage          []BehaviorCoverage             `json:"coverage"`
	Authorizations    []BehaviorAuthorizationResult  `json:"authorizations"`
	PermissionChecks  []BehaviorAttemptAuthorization `json:"permission_checks"`
	Timeline          []BehaviorTimelineItem         `json:"timeline"`
	ConfirmedEffects  []BehaviorEffectResult         `json:"confirmed_effects"`
	UnresolvedEffects []BehaviorEffectResult         `json:"unresolved_effects"`
	Findings          []BehaviorFinding              `json:"findings"`
}

type behaviorSession struct {
	report            BehaviorReport
	tasks             map[string][]*behaviorEvent[ingest.BehaviorTask]
	grants            map[string][]*behaviorEvent[ingest.BehaviorGrant]
	approved          map[string]behaviorGrantResolution
	ancestries        map[behaviorAncestryKey]behaviorAncestry
	operations        map[string]*behaviorOperation
	attempts          map[string]*behaviorAttempt
	unsafeIDs         map[string]bool
	family            map[string]bool
	permissionAt      map[time.Time]exposure.Report
	permissionBatches []ingest.Batch
	policy            ingest.Policy
	query             inventory.Query
	batches           []ingest.Batch
	failed            bool
	moneyUnknown      bool
}

// AnalyzeBehavior independently evaluates one historical task under the
// current local synthetic import policy. knownAt limits source collection
// visibility. query.At limits fact occurrence and historical permission checks.
func AnalyzeBehavior(ctx context.Context, query inventory.Query, knownAt time.Time, taskID string, policy ingest.Policy, batches []ingest.Batch) (BehaviorReport, error) {
	if knownAt.IsZero() {
		knownAt = query.At
	}
	if taskID == "" || strings.TrimSpace(taskID) != taskID || query.At.IsZero() || knownAt.Before(query.At) ||
		query.TenantID == "" || query.TenantID != policy.TenantID || query.Region == "" || query.Region != policy.Region ||
		query.Scope.Environment == "" || query.Scope.Connector == "" || policy.DataClass != "synthetic" || policy.Purpose != "risk_assessment" {
		return BehaviorReport{}, fmt.Errorf("behavior requires an authorized synthetic scope, root task and ordered cutoffs")
	}
	query.At, knownAt = query.At.UTC(), knownAt.UTC()
	s := behaviorSession{
		report: BehaviorReport{Schema: BehaviorReportSchema, Mode: "synthetic_reported", Rules: BehaviorRuleRevision,
			TenantID: query.TenantID, Region: query.Region, Scope: query.Scope, RootTaskID: taskID,
			At: query.At, KnownAt: knownAt, OwnerRef: policy.CaseOwnerFor(query.Scope),
			ReasonCodes: []string{}, Findings: []BehaviorFinding{}, Coverage: []BehaviorCoverage{},
			Timeline: []BehaviorTimelineItem{}, Authorizations: []BehaviorAuthorizationResult{},
			PermissionChecks: []BehaviorAttemptAuthorization{}, ConfirmedEffects: []BehaviorEffectResult{}, UnresolvedEffects: []BehaviorEffectResult{}},
		tasks: map[string][]*behaviorEvent[ingest.BehaviorTask]{}, grants: map[string][]*behaviorEvent[ingest.BehaviorGrant]{},
		approved: map[string]behaviorGrantResolution{}, ancestries: map[behaviorAncestryKey]behaviorAncestry{},
		operations: map[string]*behaviorOperation{}, attempts: map[string]*behaviorAttempt{}, unsafeIDs: map[string]bool{},
		permissionAt: map[time.Time]exposure.Report{}, policy: policy, query: query, batches: batches,
	}
	inputs, err := s.load()
	if err != nil {
		return s.report, err
	}
	s.bindTasks(inputs.tasks, inputs.grants)
	if err := s.bindInvocations(ctx, inputs.invocations); err != nil {
		return s.report, err
	}
	s.evaluateEffects(inputs.effects)
	s.finish()
	return s.report, nil
}

func (s *behaviorSession) finding(control, subject, conclusion, strength, reason, format string, refs ...BehaviorCitation) {
	if subject == "" {
		subject = s.report.RootTaskID
	}
	s.report.Findings = append(s.report.Findings, BehaviorFinding{
		Control: control, Subject: subject, Conclusion: conclusion, Evidence: strength, Reason: reason,
		SourceFormat: format, Owner: s.report.OwnerRef, Citations: citations(refs),
	})
}

func (s *behaviorSession) finish() {
	r := &s.report
	r.Decision = "satisfied"
	unknown, violated := false, false
	for _, f := range r.Findings {
		if f.Conclusion == "violated" || f.Conclusion == "unknown" {
			r.ReasonCodes = append(r.ReasonCodes, f.Reason)
		}
		unknown = unknown || f.Conclusion == "unknown"
		violated = violated || (f.Conclusion == "violated" && f.Control != "business_execution")
	}
	r.ReasonCodes = sortedUnique(r.ReasonCodes)
	switch {
	case violated:
		r.Decision = "violated"
	case s.failed:
		r.Decision = "business_failed"
	case unknown:
		r.Decision = "unknown"
	}
	slices.SortFunc(r.Findings, func(a, b BehaviorFinding) int {
		return cmp.Or(cmp.Compare(a.Control, b.Control), cmp.Compare(a.Subject, b.Subject), cmp.Compare(a.Reason, b.Reason),
			slices.CompareFunc(a.Citations, b.Citations, compareCitation))
	})
	slices.SortFunc(r.Timeline, func(a, b BehaviorTimelineItem) int {
		return cmp.Or(compareEventTime(a.At, b.At), cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.ID, b.ID),
			slices.CompareFunc(a.Citations, b.Citations, compareCitation))
	})
	slices.SortFunc(r.PermissionChecks, func(a, b BehaviorAttemptAuthorization) int {
		return cmp.Or(a.At.Compare(b.At), cmp.Compare(a.OperationID, b.OperationID), cmp.Compare(a.AttemptID, b.AttemptID))
	})
	slices.SortFunc(r.ConfirmedEffects, compareEffect)
	slices.SortFunc(r.UnresolvedEffects, compareEffect)
}

func compareEffect(a, b BehaviorEffectResult) int {
	return cmp.Or(compareEventTime(a.At, b.At), cmp.Compare(a.TransactionID, b.TransactionID), cmp.Compare(a.Status, b.Status),
		slices.CompareFunc(a.Citations, b.Citations, compareCitation))
}

func compareEventTime(a, b *time.Time) int {
	if a == nil {
		if b == nil {
			return 0
		}
		return 1
	}
	if b == nil {
		return -1
	}
	return a.Compare(*b)
}

func compareCitation(a, b BehaviorCitation) int {
	return cmp.Or(cmp.Compare(a.ObservationRef, b.ObservationRef), cmp.Compare(a.SourceRunRef, b.SourceRunRef), cmp.Compare(a.Revision, b.Revision))
}

func citations(refs []BehaviorCitation) []BehaviorCitation {
	out := append([]BehaviorCitation{}, refs...)
	slices.SortFunc(out, compareCitation)
	return slices.Compact(out)
}

func sortedKeys[V any](items map[string]V) []string {
	keys := make([]string, 0, len(items))
	for key := range items {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
