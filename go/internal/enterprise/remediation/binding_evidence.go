package remediation

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/Coff0xc/catchclaw/go/internal/enterprise/exposure"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/ingest"
	"github.com/Coff0xc/catchclaw/go/internal/enterprise/inventory"
	"github.com/Coff0xc/catchclaw/go/pkg/catchclaw/evidence"
)

type checkpoint struct {
	directory inventory.Snapshot
	grants    exposure.Report
}

func assessBindings(ctx context.Context, q inventory.Query, sources []ingest.Source, batches []ingest.Batch) (checkpoint, error) {
	directory, err := inventory.At(q, sources, batches)
	if err != nil {
		return checkpoint{}, err
	}
	config, err := exposure.Assess(ctx, directory, sources, batches, nil)
	return checkpoint{directory, config}, err
}

// Keep all normalized facts, including owner, aliases, release, resource,
// approval conditions and task IDs. Only effective update grants are split
// out, so their removal can be proved against the original binding change.
// A multiset preserves duplicates while ignoring export row order and
// collection metadata. Facts never leave this process.
type bindingFacts struct {
	fixed, updates, refs []string
}

type finding struct{ state, reason string }

func pending(reason string) finding { return finding{"needs_evidence", reason} }
func drift(reason string) finding   { return finding{"replan", reason} }

func (c checkpoint) collect(batches []ingest.Batch, earliest time.Time, revision string) (map[string]*bindingFacts, finding) {
	g := c.grants
	if g.Approved.State != "complete" || g.Effective.State != "complete" || len(g.Unresolved) > 0 ||
		len(c.directory.Coverage) == 0 || len(c.directory.AliasConflicts) != 0 {
		return nil, pending("incomplete_configuration")
	}
	for _, d := range g.Decisions {
		if d.State == "unknown" {
			return nil, pending("authorization_unknown")
		}
	}
	selected := map[string]string{g.Approved.RunID: g.Approved.SourceID, g.Effective.RunID: g.Effective.SourceID}
	expected := 0
	for _, coverage := range c.directory.Coverage {
		if coverage.State != "complete" || coverage.Denominator == nil || coverage.UnknownTimes != 0 {
			return nil, pending("directory_incomplete")
		}
		expected += *coverage.Denominator
		selected[coverage.RunID] = coverage.SourceID
	}
	if expected != len(c.directory.Deployments) {
		return nil, pending("directory_population_mismatch")
	}
	facts := map[string]*bindingFacts{}
	for _, d := range c.directory.Deployments {
		if len(c.directory.Resolve(d.DeploymentID)) != 1 || d.ValidFrom.Before(earliest) {
			return nil, pending("deployment_missing_or_stale")
		}
		facts[d.DeploymentID] = &bindingFacts{}
	}
	for _, packet := range batches {
		run := packet.Run
		if _, ok := selected[run.RunID]; !ok {
			continue
		}
		if run.SourceID != selected[run.RunID] || run.TenantID != g.TenantID || run.Region != g.Region || run.Scope != g.Scope ||
			run.DataClass != "synthetic" || run.Mode != "full" || run.Completeness != "complete" || run.StartedAt == nil ||
			run.EndedAt == nil || run.StartedAt.Before(earliest) || run.EndedAt.After(g.At) {
			return nil, pending("configuration_missing_or_stale")
		}
		delete(selected, run.RunID)
		for _, o := range packet.Observations {
			if o.SourceRunID != run.RunID || o.ObservedAt == nil || o.ObservedAt.Before(*run.StartedAt) || o.ObservedAt.After(*run.EndedAt) {
				return nil, pending("observation_time_unproven")
			}
			if revision != "" && o.Revision != revision {
				return nil, drift("configuration_revision_mismatch")
			}
			var identity struct {
				DeploymentID string `json:"deployment_id"`
				Operation    string `json:"operation"`
			}
			if json.Unmarshal(o.Facts, &identity) != nil || facts[identity.DeploymentID] == nil {
				return nil, drift("deployment_outside_template")
			}
			row := facts[identity.DeploymentID]
			digest, err := evidence.HashJSON(o.Facts)
			if err != nil {
				return nil, pending("invalid_normalized_fact")
			}
			value := run.Format + "/" + run.SourceID + "/" + digest
			if run.Format == ingest.PermissionsSchema && identity.Operation == "update" {
				row.updates = append(row.updates, value)
			} else {
				row.fixed = append(row.fixed, value)
			}
			row.refs = append(row.refs, o.ID)
		}
	}
	if len(selected) != 0 {
		return nil, pending("configuration_run_missing")
	}
	for _, d := range c.directory.Deployments {
		row := facts[d.DeploymentID]
		if !slices.Contains(row.refs, d.ObservationID) {
			return nil, pending("deployment_not_in_selected_run")
		}
		slices.Sort(row.fixed)
		slices.Sort(row.updates)
		slices.Sort(row.refs)
	}
	return facts, finding{}
}
