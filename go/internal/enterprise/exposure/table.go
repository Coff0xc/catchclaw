package exposure

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
)

type authorizationFact struct {
	DeploymentID     string `json:"deployment_id"`
	Resource         string `json:"resource"`
	Operation        string `json:"operation"`
	ApprovalRequired *bool  `json:"approval_required,omitempty"`
	TaskID           string `json:"task_id,omitempty"`
}

func buildTable(catalog inventory.Snapshot, sources []ingest.Source, batches []ingest.Batch, format, kind string) (authorizationTable, error) {
	table := authorizationTable{status: TableStatus{Schema: format, State: "not_configured"},
		byDeployment: map[string]map[action]grant{}, uncertain: map[string]bool{}}
	for _, s := range sources {
		if s.Schema != format || s.Scope != catalog.Scope {
			continue
		}
		if table.status.SourceID != "" {
			table.status = TableStatus{Schema: format, State: "ambiguous_source"}
			return table, nil
		}
		table.status.SourceID = s.ID
	}
	if table.status.SourceID == "" {
		return table, nil
	}
	selected, state := latestBatch(catalog, table.status.SourceID, format, batches)
	table.status.State = state
	if selected == nil {
		return table, nil
	}
	table.status.RunID = selected.Run.RunID
	if state != "complete" {
		return table, nil
	}
	for _, o := range selected.Observations {
		if table.status.SourceRevision != "" && table.status.SourceRevision != o.Revision {
			table.status.State = "mixed_revision"
			return table, nil
		}
		table.status.SourceRevision = o.Revision
		if err := table.addFact(catalog, o, kind); err != nil {
			return table, err
		}
	}
	return table, nil
}

func latestBatch(catalog inventory.Snapshot, source, format string, batches []ingest.Batch) (*ingest.Batch, string) {
	var selected *ingest.Batch
	ambiguous := false
	for i := range batches {
		run := batches[i].Run
		if run.TenantID != catalog.TenantID || run.Region != catalog.Region || run.Scope != catalog.Scope ||
			run.SourceID != source || run.Format != format || !ingest.VisibleAt(run, catalog.At) {
			continue
		}
		if run.StartedAt == nil && run.EndedAt == nil {
			return nil, "collection_time_unknown"
		}
		if selected == nil || ingest.CompareRunTime(run, selected.Run) > 0 {
			selected, ambiguous = &batches[i], false
		} else if ingest.CompareRunTime(run, selected.Run) == 0 && run.RunID != selected.Run.RunID {
			ambiguous = true
		}
	}
	switch {
	case ambiguous:
		return nil, "ambiguous_snapshot"
	case selected == nil:
		return nil, "not_connected"
	case selected.Run.Completeness != "complete":
		return selected, selected.Run.Completeness
	case selected.Run.Mode != "full":
		return selected, "delta"
	case selected.Run.EndedAt == nil:
		return selected, "collection_time_unknown"
	default:
		return selected, "complete"
	}
}

func (table *authorizationTable) addFact(catalog inventory.Snapshot, o ingest.Observation, kind string) error {
	var fact authorizationFact
	if o.Kind != kind || json.Unmarshal(o.Facts, &fact) != nil || fact.DeploymentID == "" || fact.Resource == "" || fact.Operation == "" ||
		(kind == "task_authorization" && fact.TaskID == "") {
		return fmt.Errorf("malformed authorization observation %q", o.ID)
	}
	matches := catalog.Resolve(fact.DeploymentID)
	reason := ""
	switch {
	case len(matches) == 0:
		reason = "deployment_not_in_directory"
	case len(matches) > 1:
		reason = "deployment_reference_ambiguous"
	case o.ObservedAt == nil || o.ObservedAt.IsZero() || o.ObservedAt.After(catalog.At):
		reason = "observation_time_unknown"
	case strings.ContainsAny(fact.Resource, "*?") || strings.ContainsAny(fact.Operation, "*?"):
		reason = "resource_scope_unmodeled"
	case o.ObservedAt.Before(matches[0].ValidFrom):
		reason = "observation_predates_deployment_revision"
	}
	if reason != "" {
		table.gaps = append(table.gaps, Gap{o.ID, fact.DeploymentID, reason})
		for _, d := range matches {
			table.uncertain[d.Key] = true
		}
		return nil
	}
	deployment := matches[0].Key
	actions := table.byDeployment[deployment]
	if actions == nil {
		actions = map[action]grant{}
		table.byDeployment[deployment] = actions
	}
	key := action{fact.Resource, fact.Operation}
	existing, found := actions[key]
	if !found {
		existing.approval = fact.ApprovalRequired
	} else if !sameCondition(existing.approval, fact.ApprovalRequired) {
		existing.approval = nil
		existing.ambiguous = true
	}
	existing.ids = append(existing.ids, o.ID)
	if existing.observedAt == nil || o.ObservedAt.After(*existing.observedAt) {
		existing.observedAt = o.ObservedAt
	}
	if fact.TaskID != "" {
		existing.tasks = append(existing.tasks, fact.TaskID)
	}
	actions[key] = existing
	return nil
}

func sameCondition(before, after *bool) bool {
	if before == nil || after == nil {
		return before == after
	}
	return *before == *after
}
