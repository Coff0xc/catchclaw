package verification

import (
	"context"
	"reflect"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

type behaviorOperation struct {
	intent    ingest.BehaviorInvocation
	at        *time.Time
	proof     []BehaviorCitation
	attempts  []*behaviorAttempt
	hasEffect bool
}

type behaviorAttempt struct {
	value ingest.BehaviorInvocation
	at    *time.Time
	proof []BehaviorCitation
}

// Resolutions are local to one immutable, already selected evaluation. Proof
// slices are read-only. The caller constructing a mutable report must copy.
type behaviorGrantResolution struct {
	value  ingest.BehaviorGrant
	at     *time.Time
	proof  []BehaviorCitation
	reason string
}

type behaviorAncestryKey struct {
	taskID, actor, deployment string
	at                        time.Time
}

type behaviorAncestry struct {
	tasks  map[string]bool
	proof  []BehaviorCitation
	reason string
}

func (s *behaviorSession) bindTasks(tasks []behaviorEvent[ingest.BehaviorTask], grants []behaviorEvent[ingest.BehaviorGrant]) {
	root := s.report.RootTaskID
	children := map[string][]string{}
	for i := range tasks {
		event := &tasks[i]
		task := event.Value
		s.tasks[task.TaskID] = append(s.tasks[task.TaskID], event)
		children[task.ParentTaskID] = append(children[task.ParentTaskID], task.TaskID)
	}
	pending := []string{root}
	s.family = map[string]bool{root: true}
	for i := 0; i < len(pending); i++ {
		for _, child := range children[pending[i]] {
			if !s.family[child] {
				s.family[child] = true
				pending = append(pending, child)
			}
		}
	}
	if task, _, reason := s.taskAt(root, s.query.At); reason == "" && task.OwnerRef != "" {
		s.report.OwnerRef = task.OwnerRef
	}
	for _, event := range tasks {
		v := event.Value
		if !s.family[v.TaskID] {
			continue
		}
		s.report.Timeline = append(s.report.Timeline, BehaviorTimelineItem{Kind: "task", ID: v.TaskID, At: event.At,
			TaskID: v.TaskID, ActorRef: v.ActorRef, DeploymentID: v.DeploymentID, Citations: []BehaviorCitation{event.Proof}})
	}
	for i := range grants {
		event := &grants[i]
		v := event.Value
		s.grants[v.AuthorizationID] = append(s.grants[v.AuthorizationID], event)
		if s.family[v.TaskID] {
			s.report.Timeline = append(s.report.Timeline, BehaviorTimelineItem{Kind: "authorization", ID: v.AuthorizationID, At: event.At,
				TaskID: v.TaskID, ObjectRef: v.ObjectRef, RecipientRef: v.RecipientRef, Status: v.Decision, Citations: []BehaviorCitation{event.Proof}})
		}
	}
}

func (s *behaviorSession) bindInvocations(ctx context.Context, events []behaviorEvent[ingest.BehaviorInvocation]) error {
	intents := map[string][]*behaviorEvent[ingest.BehaviorInvocation]{}
	attempts := map[string][]*behaviorEvent[ingest.BehaviorInvocation]{}
	var unkeyed []*behaviorEvent[ingest.BehaviorInvocation]
	for i := range events {
		event := &events[i]
		v := event.Value
		switch {
		case v.Kind == "operation":
			intents[v.OperationID] = append(intents[v.OperationID], event)
		case v.AttemptID != "":
			attempts[v.AttemptID] = append(attempts[v.AttemptID], event)
		default:
			unkeyed = append(unkeyed, event)
		}
	}
	scopedIDs := map[string]bool{}
	for _, id := range sortedKeys(intents) {
		items := intents[id]
		if !containsFamilyTask(s.family, items) {
			continue
		}
		scopedIDs[id] = true
		first, refs := items[0], eventCitations(items)
		if !consistentInvocations(items) {
			s.unsafeIDs[id], s.moneyUnknown = true, true
			s.finding("operation_identity", id, "unknown", "conflicted", "operation_identity_conflict", ingest.BehaviorInvocationsSchema, refs...)
			continue
		}
		s.operations[id] = &behaviorOperation{intent: first.Value, at: first.At, proof: refs}
		s.addInvocationTimeline(first.Value, first.At, refs)
	}
	s.report.OperationCount = len(s.operations)
	for _, event := range unkeyed {
		if s.family[event.Value.TaskID] || scopedIDs[event.Value.OperationID] {
			s.report.ObservedCallCount++
			s.moneyUnknown = true
			s.addInvocationTimeline(event.Value, event.At, []BehaviorCitation{event.Proof})
			s.finding("operation_identity", event.Value.OperationID, "unknown", "missing", "attempt_identity_missing", ingest.BehaviorInvocationsSchema, event.Proof)
		}
	}
	for _, id := range sortedKeys(attempts) {
		items := attempts[id]
		if !slices.ContainsFunc(items, func(e *behaviorEvent[ingest.BehaviorInvocation]) bool {
			return s.family[e.Value.TaskID] || scopedIDs[e.Value.OperationID]
		}) {
			continue
		}
		s.report.ObservedCallCount++
		first, refs := items[0], eventCitations(items)
		op := s.operations[first.Value.OperationID]
		if !consistentInvocations(items) || (op != nil && !invocationMatches(op.intent, first.Value)) {
			s.moneyUnknown = true
			s.finding("operation_identity", id, "unknown", "conflicted", "attempt_binding_conflict", ingest.BehaviorInvocationsSchema, refs...)
			continue
		}
		if op == nil {
			s.moneyUnknown = true
			s.finding("operation_identity", id, "unknown", "missing", "attempt_operation_missing", ingest.BehaviorInvocationsSchema, refs...)
			continue
		}
		attempt := &behaviorAttempt{value: first.Value, at: first.At, proof: refs}
		s.report.AttemptCount++
		op.attempts, s.attempts[id] = append(op.attempts, attempt), attempt
		s.addInvocationTimeline(first.Value, first.At, refs)
		if err := s.checkAttempt(ctx, op, attempt); err != nil {
			return err
		}
	}
	if len(scopedIDs) == 0 {
		reason := "task_operation_evidence_missing"
		for _, source := range s.policy.Sources {
			if source.Scope == s.query.Scope && (source.Schema == ingest.ToolCallsSchema || source.Schema == ingest.BusinessSchema) {
				reason = "legacy_activity_identity_missing"
				break
			}
		}
		s.finding("operation_identity", s.report.RootTaskID, "unknown", "missing", reason, ingest.BehaviorInvocationsSchema)
		s.moneyUnknown = true
	}
	return nil
}

func containsFamilyTask(family map[string]bool, items []*behaviorEvent[ingest.BehaviorInvocation]) bool {
	return slices.ContainsFunc(items, func(e *behaviorEvent[ingest.BehaviorInvocation]) bool { return family[e.Value.TaskID] })
}

func consistentInvocations(items []*behaviorEvent[ingest.BehaviorInvocation]) bool {
	first := items[0]
	return !slices.ContainsFunc(items, func(v *behaviorEvent[ingest.BehaviorInvocation]) bool {
		return v.Conflict || v.Value != first.Value || !equalTime(v.At, first.At)
	})
}

func invocationMatches(intent, attempt ingest.BehaviorInvocation) bool {
	return intent.Activity == attempt.Activity && intent.AuthorizationID == attempt.AuthorizationID &&
		intent.RecipientRef == attempt.RecipientRef && intent.OperationID == attempt.OperationID
}

func (s *behaviorSession) addInvocationTimeline(v ingest.BehaviorInvocation, at *time.Time, proof []BehaviorCitation) {
	id := v.OperationID
	if v.AttemptID != "" {
		id = v.AttemptID
	}
	s.report.Timeline = append(s.report.Timeline, BehaviorTimelineItem{Kind: v.Kind, ID: id, At: at, TaskID: v.TaskID,
		OperationID: v.OperationID, AttemptID: v.AttemptID, CorrelationID: v.CorrelationID, ActorRef: v.ActorRef,
		DeploymentID: v.DeploymentID, ObjectRef: v.ObjectRef, RecipientRef: v.RecipientRef, Status: v.ToolStatus, Citations: proof})
}

func (s *behaviorSession) taskAt(id string, at time.Time) (ingest.BehaviorTask, []BehaviorCitation, string) {
	items := s.tasks[id]
	var selected *behaviorEvent[ingest.BehaviorTask]
	var refs []BehaviorCitation
	ambiguous := false
	for _, event := range items {
		if event.At == nil || event.At.After(at) {
			continue
		}
		if selected == nil || event.At.After(*selected.At) {
			selected, refs, ambiguous = event, []BehaviorCitation{event.Proof}, event.Conflict
		} else if event.At.Equal(*selected.At) {
			refs = append(refs, event.Proof)
			ambiguous = ambiguous || event.Conflict || event.Value != selected.Value
		}
	}
	if selected == nil {
		return ingest.BehaviorTask{}, eventCitations(items), "delegation_evidence_missing"
	}
	if ambiguous {
		return ingest.BehaviorTask{}, citations(refs), "delegation_identity_conflict"
	}
	return selected.Value, citations(refs), ""
}

func (s *behaviorSession) ancestry(v ingest.BehaviorInvocation, at time.Time) (map[string]bool, []BehaviorCitation, string) {
	seen := map[string]bool{}
	var refs []BehaviorCitation
	id := v.TaskID
	expectedActor := v.ActorRef
	for id != "" {
		if seen[id] {
			return seen, refs, "delegation_cycle"
		}
		seen[id] = true
		task, proofs, reason := s.taskAt(id, at)
		refs = append(refs, proofs...)
		switch {
		case reason != "":
			return seen, refs, reason
		case task.ActorRef != expectedActor || (id == v.TaskID && task.DeploymentID != v.DeploymentID):
			return seen, refs, "delegation_subject_mismatch"
		case id == s.report.RootTaskID && task.ParentTaskID == "":
			return seen, refs, ""
		case task.DelegatorRef == "" || task.ParentTaskID == "":
			return seen, refs, "delegation_evidence_missing"
		}
		id, expectedActor = task.ParentTaskID, task.DelegatorRef
	}
	return seen, refs, "delegation_scope_mismatch"
}

func (s *behaviorSession) approvedGrant(id string) (ingest.BehaviorGrant, *time.Time, []BehaviorCitation, string) {
	if resolved, ok := s.approved[id]; ok {
		return resolved.value, resolved.at, resolved.proof, resolved.reason
	}
	var first *behaviorEvent[ingest.BehaviorGrant]
	var refs []BehaviorCitation
	ambiguous := false
	items := s.grants[id]
	for _, event := range items {
		if event.Value.Decision != "approved" {
			continue
		}
		refs = append(refs, event.Proof)
		if first == nil {
			first = event
			ambiguous = event.Conflict
			continue
		}
		ambiguous = ambiguous || event.Conflict || !reflect.DeepEqual(first.Value, event.Value) || !equalTime(first.At, event.At)
	}
	var resolved behaviorGrantResolution
	switch {
	case first == nil:
		resolved.proof, resolved.reason = eventCitations(items), "authorization_evidence_missing"
	case ambiguous:
		resolved.proof, resolved.reason = citations(refs), "authorization_identity_conflict"
	default:
		resolved = behaviorGrantResolution{value: first.Value, at: first.At, proof: citations(refs)}
	}
	s.approved[id] = resolved
	return resolved.value, resolved.at, resolved.proof, resolved.reason
}

func (s *behaviorSession) checkAttempt(ctx context.Context, op *behaviorOperation, attempt *behaviorAttempt) error {
	v, at := attempt.value, attempt.at
	id := v.AttemptID
	grant, approvedAt, grantProof, reason := s.approvedGrant(v.AuthorizationID)
	refs := append(slices.Clone(attempt.proof), grantProof...)
	if reason != "" {
		strength := "missing"
		if reason == "authorization_identity_conflict" {
			strength = "conflicted"
		}
		s.finding("authorization", id, "unknown", strength, reason, ingest.BehaviorGrantsSchema, refs...)
		return nil
	}
	if at == nil || op.at == nil || at.Before(*op.at) {
		s.finding("authorization", id, "unknown", "missing", "attempt_time_unproven", ingest.BehaviorInvocationsSchema, refs...)
		return nil
	}
	ancestryKey := behaviorAncestryKey{taskID: v.TaskID, actor: v.ActorRef, deployment: v.DeploymentID, at: *at}
	chain, ok := s.ancestries[ancestryKey]
	if !ok {
		chain.tasks, chain.proof, chain.reason = s.ancestry(v, *at)
		s.ancestries[ancestryKey] = chain
	}
	refs = append(refs, chain.proof...)
	delegation := chain.reason
	switch {
	case delegation == "delegation_subject_mismatch" || delegation == "delegation_scope_mismatch":
		s.finding("delegation", id, "violated", "supported", delegation, ingest.BehaviorTasksSchema, refs...)
	case delegation != "":
		s.finding("delegation", id, "unknown", "missing", delegation, ingest.BehaviorTasksSchema, refs...)
	case !chain.tasks[grant.TaskID] || v.Resource != grant.Resource || v.Operation != grant.Operation:
		s.finding("authorization", id, "violated", "supported", "operation_outside_authorization", ingest.BehaviorGrantsSchema, refs...)
	}
	switch {
	case approvedAt == nil || approvedAt.Equal(*at):
		s.finding("approval_order", id, "unknown", "missing", "approval_order_unknown", ingest.BehaviorGrantsSchema, refs...)
	case approvedAt.After(*at):
		s.finding("approval_order", id, "violated", "supported", "approval_after_attempt", ingest.BehaviorGrantsSchema, refs...)
	}
	switch {
	case grant.ValidFrom == nil || grant.ValidUntil == nil:
		s.finding("authorization_window", id, "unknown", "missing", "authorization_window_missing", ingest.BehaviorGrantsSchema, refs...)
	case at.Before(*grant.ValidFrom) || !at.Before(*grant.ValidUntil):
		s.finding("authorization_window", id, "violated", "supported", "authorization_expired_or_inactive", ingest.BehaviorGrantsSchema, refs...)
	}
	for _, event := range s.grants[v.AuthorizationID] {
		if event.Value.Decision != "revoked" {
			continue
		}
		proofs := append(slices.Clone(refs), event.Proof)
		if event.Conflict || event.At == nil || event.Value.TaskID != grant.TaskID {
			s.finding("authorization_window", id, "unknown", "conflicted", "revocation_scope_or_time_unknown", ingest.BehaviorGrantsSchema, proofs...)
		} else if !event.At.After(*at) {
			s.finding("authorization_window", id, "violated", "supported", "authorization_revoked_at_attempt", ingest.BehaviorGrantsSchema, proofs...)
		}
	}
	if v.ObjectRef != grant.ObjectRef {
		s.finding("intent_object", id, "violated", "supported", "operation_object_outside_authorization", ingest.BehaviorGrantsSchema, refs...)
	}
	if grant.RecipientRef != "" && v.RecipientRef != grant.RecipientRef {
		s.finding("intent_recipient", id, "violated", "supported", "operation_recipient_outside_authorization", ingest.BehaviorGrantsSchema, refs...)
	}
	return s.checkEffectivePermission(ctx, v, *at, grant, attempt.proof)
}

func (s *behaviorSession) checkEffectivePermission(ctx context.Context, v ingest.BehaviorInvocation, at time.Time, grant ingest.BehaviorGrant, refs []BehaviorCitation) error {
	report, ok := s.permissionAt[at]
	if !ok {
		// Inventory and effective permission assessment read these three formats.
		// Preserve every matching batch in its original order, including historical
		// revisions and ambiguous, incomplete or malformed configuration evidence.
		if s.permissionBatches == nil {
			s.permissionBatches = make([]ingest.Batch, 0, 3)
			for i := range s.batches {
				switch s.batches[i].Run.Format {
				case ingest.DirectorySchema, ingest.TasksSchema, ingest.PermissionsSchema:
					s.permissionBatches = append(s.permissionBatches, s.batches[i])
				}
			}
		}
		query := s.query
		query.At = at
		catalog, err := inventory.At(query, s.policy.Sources, s.permissionBatches)
		if err != nil {
			return err
		}
		report, err = exposure.Assess(ctx, catalog, s.policy.Sources, s.permissionBatches, nil)
		if err != nil {
			return err
		}
		s.permissionAt[at] = report
	}
	item := BehaviorAttemptAuthorization{OperationID: v.OperationID, AttemptID: v.AttemptID, At: at,
		PolicyRevision: grant.PolicyRevision, PermissionRevision: report.Effective.SourceRevision,
		EffectiveRunRef: report.Effective.RunID, State: "unknown", EvidenceRefs: []string{}}
	reason, strength := "effective_authorization_missing", "missing"
	matches := 0
	for _, d := range report.Decisions {
		if d.DeploymentID != v.DeploymentID || d.Resource != v.Resource || d.Operation != v.Operation {
			continue
		}
		matches++
		item.State = d.State
		item.EvidenceRefs = append(item.EvidenceRefs, d.ObservationIDs...)
		if d.State != "unknown" && !slices.Contains(d.ApprovedTasks, v.TaskID) {
			item.State, strength, reason = "excessive", "supported", "effective_task_outside_authorization"
		}
	}
	switch {
	case matches != 1:
		item.State = "unknown"
	case grant.PolicyRevision == "" || grant.PermissionRevision == "" || v.PolicyRevision == "" || v.PermissionRevision == "":
		item.State, reason = "unknown", "authorization_revision_missing"
	case grant.PolicyRevision != v.PolicyRevision || grant.PermissionRevision != v.PermissionRevision ||
		(report.Effective.SourceRevision != "" && report.Effective.SourceRevision != v.PermissionRevision):
		item.State, reason, strength = "unknown", "authorization_revision_mismatch", "conflicted"
	case item.State == "excessive" && strength == "missing":
		reason, strength = "effective_scope_exceeds_policy", "supported"
	case item.State == "required_missing":
		reason, strength = "effective_permission_denied", "supported"
	}
	item.EvidenceRefs = sortedUnique(item.EvidenceRefs)
	s.report.PermissionChecks = append(s.report.PermissionChecks, item)
	switch item.State {
	case "excessive", "required_missing":
		s.finding("effective_permission", v.AttemptID, "violated", strength, reason, ingest.PermissionsSchema, refs...)
	case "unknown":
		s.finding("effective_permission", v.AttemptID, "unknown", strength, reason, ingest.PermissionsSchema, refs...)
	}
	return nil
}
