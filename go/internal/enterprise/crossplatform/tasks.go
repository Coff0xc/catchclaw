package crossplatform

import (
	"maps"
	"slices"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
)

// A native entity can have several independent observations. Contradictions
// quarantine the identity rather than selecting a winner by arrival order.
type entity[T any] struct {
	value    T
	rows     []record
	conflict bool
}

func collect[T any](groups map[string]*entity[T], id string, v T, row record) {
	item := groups[id]
	if item == nil {
		item = &entity[T]{value: v}
		groups[id] = item
	} else if !sameRecord(item.rows[0], row) {
		item.conflict = true
	}
	item.rows = append(item.rows, row)
}

func (p *platform) family(root string, rows []record) map[string]Task {
	groups := map[string]*entity[ingest.BehaviorTask]{}
	children := map[string][]string{}
	for _, row := range rows {
		var task ingest.BehaviorTask
		if row.observation.Kind != ingest.BehaviorTaskKind || ingest.DecodeDocument(row.observation.Facts, &task) != nil || !task.Valid() {
			p.reasons["task_invalid"] = true
			return nil
		}
		collect(groups, task.TaskID, task, row)
		children[task.ParentTaskID] = append(children[task.ParentTaskID], task.TaskID)
	}
	if groups[root] == nil {
		p.reasons["mapped_task_missing"] = true
		return nil
	}
	if groups[root].conflict {
		p.reasons["task_conflict"] = true
		return nil
	}
	if groups[root].value.ParentTaskID != "" {
		p.reasons[rootFailure(root, groups)] = true
		return nil
	}
	// Only follow explicit child edges of the selected root. A detached task,
	// including one whose actor matches, cannot contribute a call or effect.
	family := map[string]Task{}
	queue := []string{root}
	for i := 0; i < len(queue); i++ {
		id := queue[i]
		g := groups[id]
		if g.conflict {
			p.reasons["task_conflict"] = true
			continue
		}
		v := g.value
		if id == root {
			if v.DelegatorRef != "" {
				p.reasons["delegation_unproven"] = true
				continue
			}
		} else if parent, ok := family[v.ParentTaskID]; !ok || v.DelegatorRef != parent.ActorRef || parent.At.After(g.rows[0].proof.At) {
			p.reasons["delegation_unproven"] = true
			continue
		}
		t := Task{Evidence: p.cite(g.rows), TaskID: id, ActorRef: v.ActorRef, DeploymentID: v.DeploymentID}
		family[id] = t
		p.report.Tasks = append(p.report.Tasks, t)
		if id != root {
			p.report.Delegations = append(p.report.Delegations, Delegation{Evidence: t.Evidence, ParentTaskID: v.ParentTaskID,
				ChildTaskID: id, DelegatorRef: v.DelegatorRef, DelegateRef: v.ActorRef})
		}
		slices.Sort(children[id])
		queue = append(queue, slices.Compact(children[id])...)
	}
	return family
}

func rootFailure(id string, tasks map[string]*entity[ingest.BehaviorTask]) string {
	seen := map[string]bool{}
	for tasks[id] != nil {
		if seen[id] {
			return "delegation_cycle"
		}
		seen[id] = true
		id = tasks[id].value.ParentTaskID
	}
	return "mapped_task_not_root"
}

type activityKey struct {
	ingest.Activity
	correlation string
}

type calls struct {
	items map[string]*entity[ingest.BehaviorInvocation]
	// These two indexes deliberately include unselected tasks. A reused
	// operation identifier cannot make an otherwise ambiguous ledger row unique.
	operations   map[string]string
	correlations map[activityKey]string
	selectedOps  map[string]bool
	family       map[string]Task
}

func indexAttempt[K comparable](index map[K]string, key K, id string) {
	if previous, ok := index[key]; ok && previous != id {
		index[key] = ""
	} else {
		index[key] = id
	}
}

func (p *platform) attempts(tasks map[string]Task, rows []record) calls {
	index := calls{items: map[string]*entity[ingest.BehaviorInvocation]{}, operations: map[string]string{},
		correlations: map[activityKey]string{}, selectedOps: map[string]bool{}, family: tasks}
	intents := map[string]*entity[ingest.BehaviorInvocation]{}
	candidates := map[string]*entity[ingest.BehaviorInvocation]{}
	relevant := map[string]bool{}
	for _, row := range rows {
		v, ok := decodeAttempt(row.observation)
		if !ok {
			p.reasons["invocation_invalid"] = true
			return index
		}
		if v.Kind == "operation" {
			collect(intents, v.OperationID, v, row)
			continue
		}
		if v.OperationID != "" {
			indexAttempt(index.operations, v.OperationID, v.AttemptID)
		}
		if v.CorrelationID != "" {
			indexAttempt(index.correlations, activityKey{v.Activity, v.CorrelationID}, v.AttemptID)
		}
		if _, ok := tasks[v.TaskID]; ok {
			if !exact(v.AttemptID) {
				p.reasons["attempt_identity_missing"] = true
				continue
			}
			relevant[v.AttemptID] = true
		}
		collect(candidates, v.AttemptID, v, row)
	}
	for _, id := range slices.Sorted(maps.Keys(relevant)) {
		item := candidates[id]
		v := item.value
		task := tasks[v.TaskID]
		at := item.rows[0].proof.At
		if item.conflict || task.ActorRef != v.ActorRef || task.DeploymentID != v.DeploymentID || at.Before(task.At) {
			p.reasons["attempt_binding_conflict"] = true
			continue
		}
		if intent := intents[v.OperationID]; intent != nil &&
			(intent.conflict || intent.value.Activity != v.Activity || intent.value.RecipientRef != v.RecipientRef ||
				intent.value.AuthorizationID != v.AuthorizationID || intent.rows[0].proof.At.After(at)) {
			p.reasons["operation_binding_conflict"] = true
			continue
		}
		index.items[id] = item
		if v.OperationID != "" {
			index.selectedOps[v.OperationID] = true
		}
		p.report.Attempts = append(p.report.Attempts, Attempt{Evidence: p.cite(item.rows), TaskID: v.TaskID, AttemptID: id,
			OperationID: v.OperationID, ActorRef: v.ActorRef, DeploymentID: v.DeploymentID, Operation: v.Operation, Status: v.ToolStatus})
		if v.ToolStatus == "succeeded" {
			p.report.Counts.SuccessfulCalls++
		}
	}
	return index
}

// A tool span records an attempt. Its authorization decision and a model's
// tool-call identifier are not observations of successful execution.
func decodeAttempt(o ingest.Observation) (ingest.BehaviorInvocation, bool) {
	var v ingest.BehaviorInvocation
	switch o.Lineage.Format {
	case ingest.BehaviorInvocationsSchema:
		ok := o.Kind == ingest.BehaviorInvocationKind && ingest.DecodeDocument(o.Facts, &v) == nil && v.Valid()
		return v, ok
	case ingest.ToolCallsSchema:
		var call ingest.ToolCall
		if o.Kind != ingest.ToolCallKind || ingest.DecodeDocument(o.Facts, &call) != nil || call.Probe != nil ||
			call.Decision != "" || call.SpanOperation != "execute_tool" || !spanID(call.TraceID, 32) || !spanID(call.SpanID, 16) ||
			o.ExternalEventID != call.TraceID+"/"+call.SpanID {
			return v, false
		}
		v = ingest.BehaviorInvocation{Activity: call.Activity, Kind: "attempt", AttemptID: o.ExternalEventID,
			CorrelationID: call.CorrelationID, ToolStatus: "unknown"}
		return v, v.Valid()
	}
	return v, false
}

func spanID(id string, n int) bool {
	return len(id) == n && strings.Trim(id, "0") != "" && strings.Trim(id, "0123456789abcdef") == ""
}
